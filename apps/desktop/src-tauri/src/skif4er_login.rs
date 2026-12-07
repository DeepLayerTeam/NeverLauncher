//! Browser login with a backend-owned OIDC transaction. No Keycloak credentials cross IPC.
use super::{official_browser_0263, SecureAuthSession};
use serde::Deserialize;
use serde_json::json;
use reqwest::{Client, Url};
use std::time::Duration;
use tokio::{net::TcpListener, sync::{watch, oneshot}};
use tauri::Emitter;
use zeroize::Zeroizing;
use super::desktop_auth::{self, SessionView, lock_session};
use std::sync::Mutex;

static LOGIN_CANCEL: Mutex<Option<watch::Sender<bool>>> = Mutex::new(None);
enum MfaInput { Code(Zeroizing<String>, bool), Passkey(serde_json::Value) }
struct PendingMfa { sender: oneshot::Sender<MfaInput>, passkey: bool }
static MFA_INPUT: Mutex<Option<PendingMfa>> = Mutex::new(None);
fn submit_mfa(input: MfaInput, passkey: bool) -> Result<(), String> {
    let mut pending = MFA_INPUT.lock().map_err(|_| "Ошибка состояния MFA")?;
    if pending.as_ref().map(|p| p.passkey) != Some(passkey) { return Err("Нет ожидающего MFA challenge данного типа".into()); }
    let sender = pending.take().ok_or("Нет ожидающего MFA challenge")?.sender;
    sender.send(input).map_err(|_| "Срок действия MFA истёк".into())
}
struct LoginAttempt;
impl Drop for LoginAttempt {
    fn drop(&mut self) {
        if let Ok(mut input) = MFA_INPUT.lock() { *input = None; }
        if let Ok(mut pending) = LOGIN_CANCEL.lock() { *pending = None; }
    }
}

#[tauri::command]
pub fn skif4er_submit_mfa(code: String, recovery: bool) -> Result<(), String> {
    let code = Zeroizing::new(code);
    if code.trim().is_empty() || code.len() > 256 || (!recovery && (code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()))) {
        return Err("Некорректный формат второго фактора".into());
    }
    submit_mfa(MfaInput::Code(code, recovery), false)
}

#[tauri::command]
pub fn skif4er_submit_passkey(credential: serde_json::Value) -> Result<(), String> {
    if !credential.is_object() || credential["type"] != "public-key" || credential.to_string().len() > 128 * 1024 { return Err("Некорректное подтверждение WebAuthn".into()); }
    submit_mfa(MfaInput::Passkey(credential), true)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MfaChallenge { status: String, method: String, transaction_token: String, expires_in_seconds: u64, #[serde(default)] public_key: serde_json::Value }

async fn complete_mfa(app: &tauri::AppHandle, client: &Client, base: &Url, response: reqwest::Response, mut cancel: watch::Receiver<bool>) -> Result<reqwest::Response, String> {
    let challenge = response.json::<Envelope<MfaChallenge>>().await.map_err(|_| "Некорректный ответ MFA")?.data;
    let passkey = challenge.method == "passkey";
    if challenge.status != "mfa-required" || (!passkey && challenge.method != "totp-or-recovery") || (passkey && !challenge.public_key["challenge"].is_string()) {
        return Err("Backend вернул неподдерживаемый метод MFA".into());
    }
    if challenge.transaction_token.is_empty() || challenge.expires_in_seconds == 0 || *cancel.borrow() { return Err("MFA challenge недействителен или отменён".into()); }
    let token = Zeroizing::new(challenge.transaction_token);
    let (tx, rx) = oneshot::channel();
    *MFA_INPUT.lock().map_err(|_| "Ошибка состояния MFA")? = Some(PendingMfa { sender: tx, passkey });
    // The transaction token remains native; only WebAuthn public options reach the renderer.
    app.emit("skif4er-mfa-required", json!({"method":challenge.method,"publicKey":challenge.public_key})).map_err(|_| "Не удалось открыть форму MFA")?;
    let input = tokio::select! {
        biased;
        _ = cancel.changed() => return Err("Вход отменён".into()),
        input = tokio::time::timeout(Duration::from_secs(challenge.expires_in_seconds.min(300)), rx) => input.map_err(|_| "Срок действия MFA истёк")?.map_err(|_| "MFA отменена")?,
    };
    if *cancel.borrow() { return Err("Вход отменён".into()); }
    let (path, body) = match input {
        MfaInput::Code(code, recovery) if !passkey => ("/api/v1/auth/oidc/skif4er-id/mfa/complete", if recovery { json!({"transactionToken":token.as_str(),"recoveryCode":code.trim()}) } else { json!({"transactionToken":token.as_str(),"totp":code.trim()}) }),
        MfaInput::Passkey(credential) if passkey => ("/api/v1/auth/passkeys/mfa/complete", json!({"transactionToken":token.as_str(),"credential":credential})),
        _ => return Err("Тип MFA challenge изменился".into()),
    };
    client.post(base.join(path).map_err(|_| "Некорректный Backend")?).json(&body).send().await.map_err(|_| "Ответ MFA не получен; начните новый вход".into())
}

#[tauri::command]
pub fn skif4er_cancel_login() -> Result<(), String> {
    let pending = LOGIN_CANCEL.lock().map_err(|_| "Ошибка состояния входа")?;
    if let Some(tx) = pending.as_ref() { let _ = tx.send(true); }
    Ok(())
}

const REDIRECT: &str = "http://127.0.0.1:8765/callback";
const AUTH_PATH: &str = "/realms/skif4er/protocol/openid-connect/auth";
#[derive(Deserialize)]
struct Envelope<T> { data: T }
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Begin { authorization_url: String, state: String, transaction: String }
#[derive(Deserialize)]
struct Complete { status: String, provider: String, user: User, session: Session, tokens: Tokens }
#[derive(Deserialize)]
struct User { id: String, email: String }
#[derive(Deserialize)]
struct Session { id: String }
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Tokens { access_token: String, refresh_token: String }

pub(super) fn backend(raw: &str) -> Result<Url, String> {
    let url = Url::parse(raw.trim()).map_err(|_| "Некорректный URL Backend")?;
    if (url.scheme() != "https" && !(url.scheme() == "http" && matches!(url.host_str(), Some("127.0.0.1" | "localhost")))) || url.host_str().is_none() || !url.username().is_empty() || url.password().is_some() || url.query().is_some() || url.fragment().is_some() || url.path() != "/" {
        return Err("Для SkiF4er ID необходим HTTPS Backend (HTTP только для локальной разработки)".into());
    }
    Ok(url)
}

fn authorization_url(raw: &str, state: &str) -> Result<Url, String> {
    let url = Url::parse(raw).map_err(|_| "Некорректный URL SkiF4er ID")?;
    if url.scheme() != "https" || url.host_str() != Some("id.skif4er.ru") || url.port_or_known_default() != Some(443) || url.path() != AUTH_PATH || !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err("Недоверенный адрес SkiF4er ID".into());
    }
    let pairs: Vec<_> = url.query_pairs().collect();
    let exact = |key: &str, value: &str| pairs.iter().filter(|(k, _)| k == key).count() == 1 && pairs.iter().any(|(k,v)| k == key && v == value);
    let single = |key: &str, min: usize| pairs.iter().filter(|(k, _)| k == key).count() == 1 && pairs.iter().any(|(k,v)| k == key && v.len() >= min);
    if !single("client_id", 1) || !single("nonce", 32) || !single("code_challenge", 43) || state.len() < 32 || !exact("state", state) || !exact("redirect_uri", REDIRECT) || !exact("response_type", "code") || !exact("code_challenge_method", "S256") {
        return Err("Некорректные параметры SkiF4er ID".into());
    }
    Ok(url)
}

#[tauri::command]
pub(super) async fn skif4er_login(app: tauri::AppHandle, backend_url: String) -> Result<SessionView, String> {
    let (tx_cancel, rx) = watch::channel(false);
    {
        let mut pending = LOGIN_CANCEL.lock().map_err(|_| "Ошибка состояния входа")?;
        if pending.is_some() { return Err("Вход уже выполняется".into()); }
        *pending = Some(tx_cancel);
    }
    let _attempt = LoginAttempt;
    let _lock = lock_session().await?;
    if *rx.borrow() { return Err("Вход отменён".into()); }
    let base = backend(&backend_url)?;
    if super::load_auth_session(backend_url.clone()).await?.is_some() { return Err("Сначала завершите или восстановите существующую сессию Launcher".into()); }
    // Fixed port is part of the registered redirect. Binding also prevents concurrent attempts.
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 8765)).await.map_err(|_| "Порт 8765 занят; завершите предыдущий вход")?;
    let client = Client::builder().redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(30)).build().map_err(|_| "Не удалось создать HTTP-клиент")?;
    let begin = client.post(base.join("/api/v1/auth/oidc/skif4er-id/begin").map_err(|_| "Некорректный Backend")?).json(&json!({"redirectUri": REDIRECT, "deviceId":"desktop-client"})).send().await.map_err(|_| "Backend недоступен")?;
    if !begin.status().is_success() { return Err(format!("SkiF4er ID недоступен (HTTP {})", begin.status().as_u16())); }
    let tx = begin.json::<Envelope<Begin>>().await.map_err(|_| "Некорректный ответ Backend")?.data;
    let url = authorization_url(&tx.authorization_url, &tx.state)?;
    if *rx.borrow() { return Err("Вход отменён".into()); }
    super::open_external_https_0356(url.to_string()).await?;
    let code = official_browser_0263::receive_callback_for(listener, &tx.state, rx.clone(), "127.0.0.1", "/callback").await?;
    if *rx.borrow() { return Err("Вход отменён".into()); }
    let mut result = client.post(base.join("/api/v1/auth/oidc/skif4er-id/complete").map_err(|_| "Некорректный Backend")?).json(&json!({"code":code.as_str(),"state":tx.state,"transaction":tx.transaction,"deviceId":"desktop-client"})).send().await.map_err(|_| "Не удалось завершить вход")?;
    if result.status().as_u16() == 202 { result = complete_mfa(&app, &client, &base, result, rx.clone()).await?; }
    if result.status().as_u16() == 202 { return Err("Политика MFA изменилась; начните новый вход".into()); }
    if !result.status().is_success() { return Err(format!("Авторизация отклонена (HTTP {})", result.status().as_u16())); }
    let data = result.json::<Envelope<Complete>>().await.map_err(|_| "Некорректная сессия Backend")?.data;
    if data.status != "authenticated" || data.provider != "skif4er-id" || data.user.id.is_empty() || data.session.id.is_empty() || data.tokens.access_token.is_empty() || data.tokens.refresh_token.is_empty() { return Err("Backend не подтвердил сессию SkiF4er ID".into()); }
    let session = SecureAuthSession { access_token:data.tokens.access_token, refresh_token:data.tokens.refresh_token, session_id:data.session.id, email:data.user.email, user_id:data.user.id, expires_at:None };
    // Once code exchange starts, finish it and revoke if cancellation arrived.
    if *rx.borrow() {
        let _ = client.post(base.join("/api/v1/auth/logout").map_err(|_| "Некорректный Backend")?).bearer_auth(&session.access_token).send().await;
        return Err("Вход отменён".into());
    }
    let result = desktop_auth::persist_login(backend_url.clone(), session.clone()).await?;
    if *rx.borrow() {
        super::delete_auth_session(backend_url).await?;
        let _ = client.post(base.join("/api/v1/auth/logout").map_err(|_| "Некорректный Backend")?).bearer_auth(&session.access_token).send().await;
        return Err("Вход отменён".into());
    }
    Ok(result)
}

#[tauri::command]
pub async fn skif4er_link(backend_url: String, expected_session_id: String) -> Result<(), String> {
    let _update = super::native_updater::operation()?;
    let base = backend(&backend_url)?;
    let session = {
        let _session = lock_session().await?;
        super::load_auth_session(backend_url.clone()).await?.ok_or("Сначала войдите в Launcher")?
    };
    if session.session_id != expected_session_id { return Err("Сессия Launcher изменилась".into()); }
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 8765)).await.map_err(|_| "Порт 8765 занят")?;
    let client = Client::builder().redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(30)).build().map_err(|_| "Не удалось создать HTTP-клиент")?;
    let begin = client.post(base.join("/api/v1/auth/providers/skif4er-id/link/begin").map_err(|_| "Некорректный Backend")?).bearer_auth(&session.access_token).json(&json!({"redirectUri": REDIRECT, "deviceId":"desktop-client"})).send().await.map_err(|_| "Backend недоступен")?;
    if !begin.status().is_success() { return Err(format!("Привязка недоступна (HTTP {}); при 403 войдите заново", begin.status().as_u16())); }
    let tx = begin.json::<Envelope<Begin>>().await.map_err(|_| "Некорректная транзакция Backend")?.data;
    let url = authorization_url(&tx.authorization_url, &tx.state)?;
    if !url.query_pairs().any(|(k,v)| k == "prompt" && v == "login") { return Err("Backend не потребовал повторный вход SkiF4er ID".into()); }
    super::open_external_https_0356(url.to_string()).await?;
    let (_cancel, rx) = watch::channel(false);
    let code = official_browser_0263::receive_callback_for(listener, &tx.state, rx, "127.0.0.1", "/callback").await?;
    // Refresh may rotate the access token while the system browser is open.
    // Serialize the final read/commit with refresh and logout.
    let _session = lock_session().await?;
    let current = super::load_auth_session(backend_url).await?.ok_or("Сессия Launcher завершена")?;
    if current.session_id != expected_session_id || current.user_id != session.user_id { return Err("Сессия Launcher изменилась".into()); }
    let result = client.post(base.join("/api/v1/auth/providers/skif4er-id/link/complete").map_err(|_| "Некорректный Backend")?).bearer_auth(&current.access_token).json(&json!({"code":code.as_str(),"state":tx.state,"transaction":tx.transaction})).send().await.map_err(|_| "Не удалось завершить привязку")?;
    if result.status().as_u16() == 409 { return Err("SkiF4er ID уже связан с аккаунтом или этот аккаунт имеет другую связь".into()); }
    if !result.status().is_success() { return Err(format!("Привязка отклонена (HTTP {})",result.status().as_u16())); }
    let body = result.json::<Envelope<serde_json::Value>>().await.map_err(|_| "Некорректный ответ привязки")?.data;
    if body["status"] != "linked" || body["provider"] != "skif4er-id" || body["identity"]["id"].as_str().unwrap_or("").is_empty() { return Err("Backend не подтвердил привязку".into()); }
    Ok(())
}

async fn management_session(backend_url: &str, expected: &str) -> Result<(Url, Client, SecureAuthSession), String> {
    let base = backend(backend_url)?;
    let session = super::load_auth_session(backend_url.to_string()).await?.ok_or("Сначала войдите в Launcher")?;
    if session.session_id != expected { return Err("Сессия Launcher изменилась".into()); }
    let client = Client::builder().redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(30)).build().map_err(|_| "Не удалось создать HTTP-клиент")?;
    Ok((base, client, session))
}

#[tauri::command]
pub async fn skif4er_identities(backend_url: String, expected_session_id: String) -> Result<Vec<serde_json::Value>, String> {
    let _session = lock_session().await?;
    let (base, client, session) = management_session(&backend_url, &expected_session_id).await?;
    let response = client.get(base.join("/api/v1/auth/identities").map_err(|_| "Некорректный Backend")?).bearer_auth(&session.access_token).send().await.map_err(|_| "Backend недоступен")?;
    if !response.status().is_success() { return Err(format!("Не удалось загрузить идентичности (HTTP {})", response.status().as_u16())); }
    let data = response.json::<Envelope<serde_json::Value>>().await.map_err(|_| "Некорректный ответ Backend")?.data;
    let items = data["items"].as_array().ok_or("Некорректный список идентичностей")?;
    if items.iter().any(|i| i["id"].as_str().unwrap_or("").is_empty() || i["provider"].as_str().unwrap_or("").is_empty()) { return Err("Некорректная идентичность".into()); }
    Ok(items.clone())
}

#[tauri::command]
pub async fn skif4er_unlink(backend_url: String, expected_session_id: String, identity_id: String) -> Result<(), String> {
    let _session = lock_session().await?;
    if identity_id.is_empty() || identity_id.len() > 200 || !identity_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') { return Err("Некорректный идентификатор".into()); }
    let (base, client, session) = management_session(&backend_url, &expected_session_id).await?;
    let url = base.join(&format!("/api/v1/auth/identities/{identity_id}")).map_err(|_| "Некорректный Backend")?;
    let response = client.delete(url).bearer_auth(&session.access_token).send().await.map_err(|_| "Backend недоступен")?;
    match response.status().as_u16() {
        403 => return Err("Для отвязки заново войдите с локальным паролем Launcher".into()),
        409 => return Err("Необходим резервный локальный способ входа".into()),
        404 => return Err("Связь не найдена; обновите список".into()),
        _ if !response.status().is_success() => return Err(format!("Отвязка отклонена (HTTP {})", response.status().as_u16())),
        _ => {}
    }
    let data = response.json::<Envelope<serde_json::Value>>().await.map_err(|_| "Некорректный ответ Backend")?.data;
    if data["status"] != "unlinked" || data["identityId"].as_str() != Some(identity_id.as_str()) { return Err("Backend не подтвердил отвязку".into()); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn mfa_accepts_only_one_expected_submission() {
        let (tx, mut rx) = oneshot::channel();
        *MFA_INPUT.lock().unwrap() = Some(PendingMfa { sender: tx, passkey: false });
        assert!(skif4er_submit_passkey(json!({"type":"public-key"})).is_err());
        assert!(skif4er_submit_mfa("bad".into(), false).is_err());
        assert!(skif4er_submit_mfa("123456".into(), false).is_ok());
        assert!(skif4er_submit_mfa("123456".into(), false).is_err());
        assert!(matches!(rx.try_recv().unwrap(), MfaInput::Code(code, false) if code.as_str()=="123456"));
    }
    #[tokio::test]
    async fn ski_callback_real_socket_rejects_mismatch_then_consumes_once() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = "abcdefghijklmnopqrstuvwxyz1234567890";
        let (_tx, rx) = watch::channel(false);
        let task = tokio::spawn(official_browser_0263::receive_callback_for(listener, state, rx, "127.0.0.1", "/callback"));
        for (query, expected) in [(format!("state={state}&code=private-code&iss=https%3A%2F%2Fevil.test"), "400 Bad Request"), (format!("state={state}&code=private-code&iss=https%3A%2F%2Fid.skif4er.ru%2Frealms%2Fskif4er"), "200 OK")] {
            let mut socket = tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).await.unwrap();
            socket.write_all(format!("GET /callback?{query} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes()).await.unwrap();
            let mut response = String::new();
            socket.read_to_string(&mut response).await.unwrap();
            assert!(response.contains(expected));
            assert!(!response.contains("private-code"));
        }
        assert_eq!(task.await.unwrap().unwrap().as_str(), "private-code");
        // The callback task has consumed the only valid code and dropped the
        // listener. Concurrent fork/exec on Darwin can briefly retain the
        // underlying descriptor. Require actual refusal, within a hard limit.
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                match tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).await {
                    Err(err) if err.kind() == std::io::ErrorKind::ConnectionRefused => break,
                    Err(err) => panic!("unexpected callback socket error: {err}"),
                    Ok(socket) => drop(socket),
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }).await.expect("one-shot callback listener must close");
    }
    #[test] fn validates_origin_and_callback() {
        let state = "abcdefghijklmnopqrstuvwxyz1234567890";
        let url = format!("https://id.skif4er.ru{AUTH_PATH}?state={state}&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback&response_type=code&code_challenge_method=S256&client_id=desktop&nonce=abcdefghijklmnopqrstuvwxyz1234567890&code_challenge=abcdefghijklmnopqrstuvwxyz1234567890ABCDEFG");
        assert!(authorization_url(&url,state).is_ok());
        assert!(authorization_url(&url.replace("id.skif4er.ru", "evil.test"),state).is_err());
        assert!(authorization_url(&format!("{url}&state={state}"),state).is_err());
        assert!(backend("http://example.com").is_err());
        assert!(backend("https://example.com").is_ok());
        let request = format!("GET /callback?state={state}&code=abc HTTP/1.1\r\nHost: 127.0.0.1:8765\r\n\r\n");
        assert_eq!(official_browser_0263::parse_callback_for(&request,8765,state,"127.0.0.1","/callback"), official_browser_0263::Callback::Code("abc".into()));
        let wrong_issuer = request.replace("&code=abc", "&code=abc&iss=https%3A%2F%2Fevil.test");
        assert_eq!(official_browser_0263::parse_callback_for(&wrong_issuer,8765,state,"127.0.0.1","/callback"), official_browser_0263::Callback::Reject);
        let duplicate = request.replace("&code=abc", "&code=abc&iss=x&iss=y");
        assert_eq!(official_browser_0263::parse_callback_for(&duplicate,8765,state,"127.0.0.1","/callback"), official_browser_0263::Callback::Reject);
    }
}
