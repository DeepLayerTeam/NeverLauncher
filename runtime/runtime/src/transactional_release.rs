//! Установка клиента целым релизом с восстановлением после сбоя. Сетевые обработчики записывают файлы только
//! в промежуточный каталог. Устойчивый журнал опережающей записи публикуется до изменения любого
//! рабочего файла, а прежние байты сохраняются до подтверждения безопасности следующего релиза.
use crate::{download_scheduler::{self, DownloadLimits, ProgressSink}, file_ownership, platform_fs,
    network_resilience::Directive, safe_join, sha256_file, release_generations,
    verify_manifest_signature, resolved_download_0246, DownloadResult, Manifest};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fs, io::{Read, Write}, path::{Path, PathBuf}, sync::{Arc, Mutex}};
use tokio::sync::watch;

const MAX_STATE: u64 = 32 * 1024 * 1024;
const SCHEMA: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Release {
    manifest: Manifest,
    installed: Vec<String>,
    id: String,
    #[serde(default,skip_serializing_if="Option::is_none")]
    preset: Option<String>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    plan_sha256: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Pointer { schema: u32, generation: u64, active: Option<Release> }
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Backup {
    path: String,
    old_sha256: Option<String>,
    new_sha256: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Journal {
    schema: u32,
    generation: u64,
    state: String,
    previous: Option<Release>,
    next: Release,
    backup_id: String,
    entries: Vec<Backup>,
}

fn base(root: &Path) -> PathBuf { root.join(".launcher").join("client-releases") }
fn state_path(root: &Path, kind: &str, slot: usize) -> PathBuf {
    base(root).join(format!("{kind}-{slot}.json"))
}
fn validate_id(id: &str) -> Result<(), String> {
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) { return Err("Некорректное значение: идентификатор транзакции релиза".into()); }
    Ok(())
}
fn io_err(context: &str, err: std::io::Error) -> String { format!("{context}: {err}") }
fn safe_dir(root: &Path, path: &Path) -> Result<(), String> {
    file_ownership::ensure_no_symlinks(root, path)?;
    fs::create_dir_all(path).map_err(|e| io_err("Создание каталога релиза", e))?;
    file_ownership::ensure_no_symlinks(root, path)
}
fn sync_dir(path: &Path) -> Result<(), String> {
    #[cfg(unix)] {
        fs::File::open(path).and_then(|f| f.sync_all())
            .map_err(|e| format!("Сохранение каталога {}: {e}", path.display()))?;
    }
    #[cfg(not(unix))] { let _ = path; }
    Ok(())
}
fn write_slot<T: Serialize>(root: &Path, kind: &str, generation: u64, value: &T) -> Result<(), String> {
    let dest = state_path(root, kind, (generation % 2) as usize);
    let data = serde_json::to_vec(value).map_err(|e| e.to_string())?;
    if data.len() as u64 > MAX_STATE { return Err("Состояние релиза превышает допустимый размер".into()); }
    let temp = dest.with_extension(format!("{:016x}.tmp", rand::random::<u64>()));
    file_ownership::ensure_no_symlinks(root, &dest)?;
    let mut created = false;
    let result = (|| -> Result<(), String> {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&temp)
            .map_err(|e| e.to_string())?;
        created = true;
        f.write_all(&data).and_then(|_| f.sync_all()).map_err(|e| e.to_string())?;
        drop(f);
        // Никогда не удаляйте ячейку указателя перед заменой. Ошибка совместного доступа
        // или отключение питания должны оставить последний устойчивый указатель целым.
        platform_fs::replace_file(root, &temp, &dest)?;
        sync_dir(&base(root))
    })();
    if result.is_err() && created { let _ = fs::remove_file(&temp); }
    result
}
fn read_slot<T: for<'de> Deserialize<'de>>(root: &Path, kind: &str, slot: usize) -> Option<T> {
    let path = state_path(root, kind, slot);
    file_ownership::ensure_no_symlinks(root, &path).ok()?;
    let meta = fs::symlink_metadata(&path).ok()?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > MAX_STATE { return None; }
    serde_json::from_slice(&fs::read(path).ok()?).ok()
}
fn state_exists(root: &Path, kind: &str) -> bool {
    (0..2).any(|slot| fs::symlink_metadata(state_path(root, kind, slot)).is_ok())
}
fn pointer(root: &Path) -> Result<Pointer, String> {
    let a: Option<Pointer> = read_slot(root, "active", 0);
    let b: Option<Pointer> = read_slot(root, "active", 1);
    let valid = [a, b].into_iter().flatten().filter(|x| x.schema == SCHEMA).max_by_key(|x| x.generation);
    valid.ok_or_else(|| "Указатель релиза клиента повреждён".to_string()).or_else(|e| {
        if state_exists(root, "active") { Err(e) } else { Ok(Pointer { schema: SCHEMA, generation: 0, active: None }) }
    })
}
fn journal(root: &Path) -> Result<Option<Journal>, String> {
    let a: Option<Journal> = read_slot(root, "switch", 0);
    let b: Option<Journal> = read_slot(root, "switch", 1);
    let valid = [a, b].into_iter().flatten().filter(|j| j.schema == SCHEMA && matches!(j.state.as_str(), "switching" | "complete" | "reverting"))
        .max_by_key(|j| j.generation);
    if valid.is_none() && state_exists(root, "switch") { return Err("Повреждён журнал переключения релизов клиента".into()); }
    Ok(valid)
}
fn last_known_good(root: &Path) -> Result<Option<Journal>, String> {
    let a: Option<Journal> = read_slot(root, "last-known-good", 0);
    let b: Option<Journal> = read_slot(root, "last-known-good", 1);
    let valid = [a, b].into_iter().flatten().filter(|j| j.schema == SCHEMA && j.state == "complete")
        .max_by_key(|j| j.generation);
    if valid.is_none() && state_exists(root, "last-known-good") {
        return Err("Метаданные последней работоспособной версии повреждены".into());
    }
    Ok(valid)
}
// Explicitly release exclusive locks on scope exit. On Unix flock belongs to
// the open file description, which can temporarily be inherited by a child
// during concurrent process creation (before close-on-exec takes effect).
// Dropping only our descriptor can keep the lock alive in that interval.
struct ExclusiveReleaseLock(fs::File);
impl Drop for ExclusiveReleaseLock {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.0);
    }
}

fn lock(root: &Path) -> Result<ExclusiveReleaseLock, String> {
    fs::create_dir_all(root).map_err(|e| e.to_string())?;
    let root = root.canonicalize().map_err(|e| e.to_string())?;
    safe_dir(&root, &base(&root))?;
    let path = base(&root).join("release.lock");
    file_ownership::ensure_no_symlinks(&root, &path)?;
    let file = fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path).map_err(|e| e.to_string())?;
    file.try_lock_exclusive().map_err(|e| format!("Файлы релиза заняты (возможно, запущен Minecraft): {e}"))?;
    Ok(ExclusiveReleaseLock(file))
}
fn validate_release(release: &Release, key: &str) -> Result<(), String> {
    validate_id(&release.id)?;
    verify_manifest_signature(&release.manifest, key)?;
    file_ownership::validate_download_targets(&release.manifest)?;
    let plan=resolved_download_0246::resolve(&release.manifest,release.preset.as_deref())?;
    if let Some(digest)=&release.plan_sha256 {
        if digest!=&plan.sha256 { return Err("Не совпадает идентификатор установленного плана запуска".into()); }
    }
    let mut seen = BTreeSet::new();
    for p in &release.installed {
        if !plan.selected_paths.contains(p) || !seen.insert(p) {
            return Err(format!("Некорректная запись о принадлежности файлов релизу: {p}"));
        }
    }
    // Manifest v3 требует полного выбранного набора, включая необязательные
    // компоненты: отсутствие выбранного JAR нельзя считать основанием для его удаления.
    if release.manifest.schema_version == "3.0" {
        for file in &plan.files {
            if !seen.contains(&file.path) {
                return Err(format!("Выбранный подписанный файл компонента не установлен: {}",file.path));
            }
        }
    }
    Ok(())
}
fn expected<'a>(release: &'a Release, path: &str) -> Option<(&'a str, u64)> {
    release.manifest.files.iter().find(|f| f.path == path).map(|f| (f.sha256.as_str(), f.size))
}
fn hash(path: &Path) -> Result<String, String> {
    let mut file = fs::File::open(path).map_err(|e| e.to_string())?;
    let mut digest = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 { break; }
        digest.update(&buf[..n]);
    }
    Ok(hex::encode(digest.finalize()))
}
fn matches_digest(path: &Path, digest: &str, length: u64) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink() && m.len() == length)
        && hash(path).is_ok_and(|actual| actual.eq_ignore_ascii_case(digest))
}
async fn matches_digest_async(path: &Path, digest: &str, length: u64) -> bool {
    tokio::fs::symlink_metadata(path).await.is_ok_and(|m| m.is_file() && !m.file_type().is_symlink() && m.len() == length)
        && sha256_file(path).await.is_ok_and(|actual| actual.eq_ignore_ascii_case(digest))
}
fn verify_installed(root: &Path, release: &Release) -> Result<bool, String> {
    for p in &release.installed {
        let path = safe_join(root, p)?;
        file_ownership::ensure_no_symlinks(root, &path)?;
        let (sha, size) = expected(release, p).ok_or("В релизе отсутствует подписанный файл")?;
        if !matches_digest(&path, sha, size) { return Ok(false); }
    }
    Ok(true)
}
fn verify_journal(root: &Path, j: &Journal, key: &str) -> Result<(), String> {
    validate_release(&j.next, key)?;
    if let Some(ref old) = j.previous { validate_release(old, key)?; }
    validate_id(&j.backup_id)?;
    let old: BTreeSet<_> = j.previous.as_ref().map(|p| p.installed.iter().map(String::as_str).collect()).unwrap_or_default();
    let new: BTreeSet<_> = j.next.installed.iter().map(String::as_str).collect();
    let all: BTreeSet<_> = old.union(&new).copied().collect();
    if j.entries.len() != all.len() { return Err("Не совпадает количество путей в журнале обновления релиза".into()); }
    for (entry, signed_path) in j.entries.iter().zip(all) {
        if entry.path != signed_path || entry.new_sha256.is_some() != new.contains(signed_path) {
            return Err("Журнал релиза содержит неподписанные пути".into());
        }
        if let Some(ref digest) = entry.old_sha256 {
            if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) { return Err("Некорректное значение: «хеш резервной копии»".into()); }
        }
        if let Some(ref digest) = entry.new_sha256 {
            if expected(&j.next, &entry.path).is_none_or(|(sha, _)| !sha.eq_ignore_ascii_case(digest)) { return Err("Контрольная сумма целевого файла в журнале не совпадает".into()); }
        }
        let path = safe_join(root, &entry.path)?;
        file_ownership::ensure_no_symlinks(root, &path)?;
    }
    Ok(())
}
// После восстановления сохраняем последний действительно другой проверенный релиз.
// Восстановление заменяет байты внутри ТОГО ЖЕ подписанного набора; резервная копия может
// содержать повреждённые исправляемые файлы и потому не годится для отката.
// Контрольная точка перехода A → B остаётся действительной после B → исправленный B, если
// ранее активный релиз точно совпадает с релизом, установленным этой точкой.
fn rollback_checkpoint(root: &Path, completed: &Journal, key: &str) -> Result<Option<Journal>, String> {
    if completed.state != "complete" {
        return Err("Для контрольной точки отката необходимо завершить переключение релиза".into());
    }
    let Some(previous) = completed.previous.as_ref() else {
        // При чистой установке откатываться не к чему.
        return Ok(None);
    };
    let same_selection = previous.manifest.signature.as_ref().map(|s| (&s.signature, &s.public_key))
        == completed.next.manifest.signature.as_ref().map(|s| (&s.signature, &s.public_key))
        && previous.preset == completed.next.preset
        && previous.installed.iter().collect::<BTreeSet<_>>()
            == completed.next.installed.iter().collect::<BTreeSet<_>>();
    if !same_selection {
        // При настоящем обновлении или смене пресета сохраняем проверенного предшественника.
        return Ok(Some(completed.clone()));
    }
    let Some(mut saved) = last_known_good(root)? else { return Ok(None); };
    verify_journal(root, &saved, key)?;
    if saved.next.id != previous.id || saved.previous.is_none() {
        // Нет совпадающего более раннего, отличного релиза. Никогда не считайте повреждённые
        // байты до восстановления последней заведомо исправной резервной копией.
        return Ok(None);
    }
    // Подписанный набор файлов идентичен, поэтому сохранённая копия перехода A → B и
    // записи владения всё ещё описывают переход A → исправленный B. Меняется только идентичность
    // активного релиза; доверенные байты A остаются в прежней резервной копии.
    saved.next = completed.next.clone();
    saved.generation = saved.generation.max(completed.generation)
        .checked_add(1).ok_or("Переполнение поколения журнала релизов")?;
    verify_journal(root, &saved, key)?;
    Ok(Some(saved))
}
fn persist_rollback_checkpoint(root: &Path, completed: &Journal, key: &str) -> Result<(), String> {
    if let Some(checkpoint) = rollback_checkpoint(root, completed, key)? {
        write_slot(root, "last-known-good", checkpoint.generation, &checkpoint)?;
    }
    Ok(())
}

fn backup_dir(root: &Path, id: &str) -> PathBuf { base(root).join("backups").join(id) }
fn copy_durable(src: &Path, dest: &Path) -> Result<(), String> {
    if let Some(parent) = dest.parent() { fs::create_dir_all(parent).map_err(|e| e.to_string())?; }
    let mut created = false;
    let result = (|| {
        let mut input = fs::File::open(src).map_err(|e| format!("Чтение источника резервной копии {}: {e}", src.display()))?;
        // create_new отклоняет подставленную символическую ссылку или существующий путь резервной копии.
        let mut output = fs::OpenOptions::new().write(true).create_new(true).open(dest)
            .map_err(|e| format!("Создание надёжной копии {}: {e}", dest.display()))?;
        created = true;
        std::io::copy(&mut input, &mut output).map_err(|e| format!("Потоковое копирование данных: {e}"))?;
        output.set_permissions(input.metadata().map_err(|e| e.to_string())?.permissions())
            .map_err(|e| format!("Сохранение разрешений управляемых файлов: {e}"))?;
        output.sync_all().map_err(|e| format!("Сброс надёжной копии на диск: {e}"))?;
        drop(output);
        if let Some(parent) = dest.parent() { sync_dir(parent)?; }
        Ok(())
    })();
    if result.is_err() && created { let _ = fs::remove_file(dest); }
    result
}
fn switch_file(root: &Path, source: &Path, destination: &Path) -> Result<(), String> {
    let parent = destination.parent().ok_or("У целевого пути отсутствует родительский каталог")?;
    file_ownership::ensure_no_symlinks(root, destination)?;
    safe_dir(root, parent)?;
    platform_fs::replace_file(root, source, destination)
}
fn restore(root: &Path, j: &Journal) -> Result<(), String> {
    let back = backup_dir(root, &j.backup_id);
    // Отклоняйте альтернативные регистры путей, вредоносные точки перенаправления и запрещённые назначения
    // ДО того, как восстановление изменит хотя бы один рабочий файл.
    let destinations: Vec<_> = j.entries.iter().map(|e| safe_join(root, &e.path)).collect::<Result<_, _>>()?;
    platform_fs::preflight_targets(root, &destinations)?;
    // Проверьте ВСЕ резервные байты до изменения даже первого целевого файла.
    for e in &j.entries {
        if let Some(ref digest) = e.old_sha256 {
            let saved = safe_join(&back, &e.path)?;
            file_ownership::ensure_no_symlinks(root, &saved)?;
            if !hash(&saved)?.eq_ignore_ascii_case(digest) {
                return Err(format!("Резервная копия последней работоспособной версии повреждена: {}", e.path));
            }
        }
    }
    for e in &j.entries {
        let target = safe_join(root, &e.path)?;
        platform_fs::check_target(root, &target)?;
        match &e.old_sha256 {
            Some(_) => {
                let source = safe_join(&back, &e.path)?;
                let tmp = target.with_extension(format!("nl-restore-{:016x}", rand::random::<u64>()));
                copy_durable(&source, &tmp)?;
                switch_file(root, &tmp, &target)?;
            },
            None => {
                match fs::remove_file(&target) {
                    Ok(()) => { if let Some(parent) = target.parent() { sync_dir(parent)?; } },
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                    Err(err) => return Err(format!("Не удалось удалить недавно установленный файл {}: {err}", e.path)),
                }
            }
        }
    }
    let current = pointer(root)?;
    write_slot(root, "active", current.generation + 1,
        &Pointer { schema: SCHEMA, generation: current.generation + 1, active: j.previous.clone() })?;
    Ok(())
}
fn recover_locked(root: &Path, key: &str) -> Result<(), String> {
    let Some(mut j) = journal(root)? else { return Ok(()); };
    if j.state == "complete" {
        if let Some(active) = pointer(root)?.active {
            validate_release(&active,key)?;
            if verify_installed(root,&active)? { release_generations::accept(root,&active.manifest)?; crate::trust_policy::accept(root,&active.manifest,key)?; }
        }
        return Ok(());
    }
    verify_journal(root, &j, key)?;
    let current = pointer(root)?;
    let published = current.active.as_ref().is_some_and(|p| p.id == j.next.id);
    let roll_forward = j.state != "reverting" && published && verify_installed(root, &j.next)?;
    if !roll_forward { restore(root, &j)?; }
    j.state = "complete".into();
    j.generation += 1;
    if roll_forward { persist_rollback_checkpoint(root, &j, key)?; }
    write_slot(root, "switch", j.generation, &j)?;
    if let Some(active) = pointer(root)?.active {
        validate_release(&active,key)?;
            if verify_installed(root,&active)? { release_generations::accept(root,&active.manifest)?; crate::trust_policy::accept(root,&active.manifest,key)?; }
    }
    Ok(())
}
/// Возвращает нативному приложению только идентичности подписанного каталога, чтобы оно
/// получило независимые разрешения сервера перед откатом на несколько релизов
/// или восстановлением после сбоя. Операции с диском и перечни разрешений из
/// интерфейса не принимаются. Журналы и владение проверяются при выполнении.
pub fn release_manifests_for_permissions_0393(root:&Path,key:&str,include_last_known_good:bool)->Result<Vec<Manifest>,String>{
    let _guard=lock(root)?;
    let root=root.canonicalize().map_err(|e|e.to_string())?;
    let mut manifests=Vec::new();
    let mut append=|m:&Manifest|->Result<(),String>{
        verify_manifest_signature(m,key)?;
        if manifests.iter().any(|x:&Manifest|x.signature.as_ref().map(|v|&v.signature)==m.signature.as_ref().map(|v|&v.signature)){
            return Ok(());
        }
        manifests.push(m.clone());Ok(())
    };
    if let Some(active)=pointer(&root)?.active {append(&active.manifest)?;}
    if let Some(j)=journal(&root)? {
        append(&j.next.manifest)?;
        if let Some(previous)=j.previous {append(&previous.manifest)?;}
    }
    if include_last_known_good {
        if let Some(j)=last_known_good(&root)? {
            append(&j.next.manifest)?;
            if let Some(previous)=j.previous {append(&previous.manifest)?;}
        }
    }
    Ok(manifests)
}
/// Читает только подписанную идентичность, необходимую для запроса новых прав сервера.
/// Это НЕ проверка установленных файлов. Вызывающие стороны ОБЯЗАНЫ затем выполнить
/// verified_active_selection в области авторизованных разрешений Runtime.
pub fn active_manifest_for_permissions_0392(root:&Path,key:&str)->Result<Option<Manifest>,String>{
    let _guard=lock(root)?;
    let canonical=root.canonicalize().map_err(|e|e.to_string())?;
    let stored=pointer(&canonical)?.active;
    match stored {
        Some(release)=>{
            verify_manifest_signature(&release.manifest,key)?;
            Ok(Some(release.manifest))
        },
        None=>Ok(None),
    }
}
/// Вызывается перед ЛЮБЫМ запуском или планом и до подготовки следующего релиза. Если переключение
/// прервалось, восстановите полный старый набор до разрешения запуска игры.
pub async fn recover(root: &Path, key: &str) -> Result<(), String> {
    let root = root.to_path_buf(); let key = key.to_owned();
    crate::component_catalog_0241::spawn_blocking_with_permissions_0392(move || {
        let _guard = lock(&root)?;
        let root = root.canonicalize().map_err(|e| e.to_string())?;
        recover_locked(&root, &key)
    }).await.map_err(|e| e.to_string())?
}
/// Запретите запуск с посторонним манифестом, даже корректно подписанным, при зарегистрированном
/// активном релизе. Вызывающий код всё равно выполняет полную проверку целостности файлов.
pub async fn acquire_launch_lease(manifest: &Manifest, root: &Path, key: &str) -> Result<std::sync::Arc<fs::File>, String> {
    verify_manifest_signature(manifest, key)?;
    let root = root.to_path_buf(); let key = key.to_owned(); let signed = manifest.clone();
    crate::component_catalog_0241::spawn_blocking_with_permissions_0392(move || {
        fs::create_dir_all(&root).map_err(|e| e.to_string())?;
        let root = root.canonicalize().map_err(|e| e.to_string())?;
        safe_dir(&root, &base(&root))?;
        let path = base(&root).join("release.lock");
        file_ownership::ensure_no_symlinks(&root, &path)?;
        let file = fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&path).map_err(|e| e.to_string())?;
        // Сначала восстановите данные, если игра не запущена. Если другая игра удерживает
        // общую аренду, журнал уже должен быть завершён.
        match file.try_lock_exclusive() {
            Ok(()) => {
                let recovered = recover_locked(&root, &key);
                let _ = FileExt::unlock(&file);
                recovered?;
            },
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => (),
            Err(e) => return Err(format!("Ошибка блокировки запуска релиза: {e}")),
        }
        file.lock_shared().map_err(|e| format!("Общая блокировка релиза на время запуска: {e}"))?;
        if journal(&root)?.is_some_and(|j| j.state != "complete") {
            return Err("Транзакция релиза не завершена: перед запуском требуется восстановление".into());
        }
        release_generations::check(&root,&signed)?;
        crate::trust_policy::check_launch(&root,&signed,&key)?;
        if let Some(active) = pointer(&root)?.active {
            validate_release(&active, &key)?;
            let new_sig = signed.signature.as_ref().map(|s| (&s.signature, &s.public_key));
            let current_sig = active.manifest.signature.as_ref().map(|s| (&s.signature, &s.public_key));
            if new_sig != current_sig { return Err("Запуск заблокирован: запрошенный манифест не относится к активному релизу клиента".into()); }
        }
        Ok(std::sync::Arc::new(file))
    }).await.map_err(|e| e.to_string())?
}

// Сравните запрошенный набор с активным проверенным релизом до запуска.
// Одна только смена пункта интерфейса не должна незаметно запускать старый пресет.
pub async fn ensure_active_preset(manifest:&Manifest,root:&Path,key:&str,preset:Option<&str>)->Result<(),String>{
    verify_manifest_signature(manifest,key)?;
    let wanted_plan=resolved_download_0246::resolve(manifest,preset)?;
    let wanted=crate::component_catalog_0241::active_files(manifest,preset)?;
    let active=pointer(root)?.active.ok_or("Релиз клиента не установлен")?;
    validate_release(&active,key)?;
    if let Some(ref installed_digest)=active.plan_sha256 {
        if wanted_plan.sha256!=*installed_digest {
            return Err("Выбранный план отличается от установленного: сначала установите выбранный пресет".into());
        }
    }
    if active.manifest.signature.as_ref().map(|s|&s.signature)!=manifest.signature.as_ref().map(|s|&s.signature){return Err("Действующий релиз клиента не совпадает с подписанным манифестом".into())}
    let actual=crate::component_catalog_0241::active_files(manifest,active.preset.as_deref())?;
    if wanted!=actual {return Err("Выбранный набор компонентов не установлен; сначала установите этот набор".into())}
    // Два набора могут содержать одинаковые файлы, но разные подписанные действия
    // запуска. Не принимайте смену пресета только в интерфейсе за установленный набор.
    if manifest.component_catalog.as_ref().is_some_and(|c|c.schema_version=="5.0") {
        let requested=preset.filter(|s|!s.is_empty()).unwrap_or_default();
        let installed=active.preset.as_deref().filter(|s|!s.is_empty()).unwrap_or_default();
        if requested!=installed {
            return Err("Действия выбранного пресета отличаются от установленного релиза: сначала установите пресет".into())
        }
    }
    Ok(())
}
// Действия v5 нельзя применять к лишь скачанному, но не зафиксированному
// манифесту. Даже пресеты по умолчанию требуют идентичного подписанного активного релиза.
pub fn require_installed_preset_0245(manifest:&Manifest,root:&Path)->Result<Option<String>,String>{
    let active=pointer(root)?.active.ok_or("Для операций с подписанными компонентами необходим установленный активный релиз")?;
    let expected=manifest.signature.as_ref().map(|s|(&s.signature,&s.public_key));
    let actual=active.manifest.signature.as_ref().map(|s|(&s.signature,&s.public_key));
    if expected!=actual{return Err("Подписанный план действий с компонентами не соответствует установленному релизу".into())}
    if let Some(ref digest)=active.plan_sha256 {
        if resolved_download_0246::resolve(manifest,active.preset.as_deref())?.sha256!=*digest {
            return Err("Не совпадает идентификатор установленного подписанного плана действий".into());
        }
    }
    Ok(active.preset)
}

// Используется для точного установленного набора при проверке файлов перед запуском.
pub fn active_preset_for_manifest(manifest:&Manifest,root:&Path)->Option<String>{
    let active=pointer(root).ok()?.active?;
    if active.manifest.signature.as_ref().map(|s|&s.signature)==manifest.signature.as_ref().map(|s|&s.signature){active.preset}else{None}
}

pub async fn ready_for_launch(manifest: &Manifest, root: &Path, key: &str) -> Result<(), String> {
    let _lease = acquire_launch_lease(manifest, root, key).await?;
    Ok(())
}

// Без повторной подготовки можно использовать только файл из прежней ПРОВЕРЕННОЙ записи управляемого
// владения с идентичными подписанными размером и хешем. Совпадающий файл игрока
// НИКОГДА не становится управляемым автоматически.
fn reusable_file(root:&Path, previous:Option<&Release>, next:&Release, path:&str)->Result<bool,String>{
    let Some(old)=previous else {return Ok(false)};
    if !old.installed.iter().any(|p|p==path) {return Ok(false)}
    let (old_sha,old_size)=expected(old,path).ok_or("В предыдущем подписанном списке владения отсутствует файл")?;
    let (new_sha,new_size)=expected(next,path).ok_or("В новом подписанном списке владения отсутствует файл")?;
    if old_size!=new_size || !old_sha.eq_ignore_ascii_case(new_sha) {return Ok(false)}
    let location=safe_join(root,path)?;
    file_ownership::ensure_no_symlinks(root,&location)?;
    Ok(matches_digest(&location,new_sha,new_size))
}

// До публикации ЛЮБОГО журнала переключения для каждого целевого пути требуется
// подготовленный файл или неизменённый проверенный файл из прежнего управляемого набора.
fn verify_prepared(root:&Path,stage:&Path, next:&Release, previous:Option<&Release>)->Result<(),String>{
    for p in &next.installed {
        if reusable_file(root,previous,next,p)? {continue}
        let (sha,size)=expected(next,p).ok_or("Отсутствует подписанный файл из плана")?;
        let staged=safe_join(stage,p)?;
        file_ownership::ensure_no_symlinks(root,&staged)?;
        if !matches_digest(&staged,sha,size){return Err(format!("Подготовленный файл клиента не прошёл проверку SHA-256: {p}"))}
    }
    Ok(())
}

fn commit(root: &Path, next: Release, key: &str, stage: &Path) -> Result<(), String> {
    let _guard = lock(root)?;
    recover_locked(root, key)?;
    validate_release(&next, key)?;
    release_generations::check(root,&next.manifest)?;
    crate::trust_policy::check(root,&next.manifest,key)?;
    let current = pointer(root)?;
    verify_prepared(root,stage,&next,current.active.as_ref())?;
    // Барьер устойчивости для всех проверенных подготовленных байтов и записей
    // каталогов. Журнал можно публиковать только после их устойчивой записи.
    let mut parents = BTreeSet::new();
    for path in &next.installed {
        // Ранее управляемый рабочий файл, проверенный по SHA-256, уже
        // устойчиво записан. В дельта-транзакции ему не соответствует промежуточный файл.
        if reusable_file(root,current.active.as_ref(),&next,path)? {continue}
        let file_path = safe_join(stage, path)?;
        fs::OpenOptions::new().write(true).open(&file_path).and_then(|f| f.sync_all())
            .map_err(|e| format!("Сохранение подготовленного файла {path}: {e}"))?;
        if let Some(parent) = file_path.parent() { parents.insert(parent.to_path_buf()); }
    }
    for parent in parents { sync_dir(&parent)?; }
    if let Some(ref old) = current.active {
        validate_release(old, key)?;
        // Дополнительно сверяйте активный подписанный релиз с устойчивой
        // контрольной меткой: утрата одного локального журнала не должна разрешить повтор.
        // Поколение 0 — прежний режим без контрольной метки. Сохраняем обычный
        // порядок подписанного обновления; после использования положительного поколения запрещаем любой
        // откат или двусмысленность, включая возврат к нулю.
        if (next.manifest.game_release_generation > 0 || old.manifest.game_release_generation > 0) &&
           (next.manifest.game_release_generation < old.manifest.game_release_generation ||
            (next.manifest.game_release_generation == old.manifest.game_release_generation &&
             next.manifest.signature.as_ref().map(|s| &s.signature) != old.manifest.signature.as_ref().map(|s| &s.signature))) {
            return Err("Подписанный gameReleaseGeneration не позволяет заменить активный релиз более старым или иным содержимым".into());
        }
        if !verify_installed(root, old)? && old.manifest.signature.as_ref().map(|s| &s.signature) != next.manifest.signature.as_ref().map(|s| &s.signature) {
            return Err("Активный релиз повреждён; восстановите последнюю работоспособную версию перед обновлением на другой релиз".into());
        }
        if old.manifest.project_id != next.manifest.project_id || old.manifest.profile_id != next.manifest.profile_id {
            return Err("Активный релиз относится к другому проекту или профилю".into());
        }
    }
    let previous = current.active;
    let mut all = BTreeSet::new();
    if let Some(ref old) = previous { all.extend(old.installed.iter().cloned()); }
    all.extend(next.installed.iter().cloned());
    let new_paths: BTreeSet<_> = next.installed.iter().map(String::as_str).collect();
    let backup_id = format!("{:032x}", rand::random::<u128>());
    let back = backup_dir(root, &backup_id);
    safe_dir(root, &back)?;
    // Резервируем текущие байты и один возможный временный файл восстановления на каждый файл.
    // Если места на диске уже недостаточно, НИ ОДИН рабочий файл ещё не изменён.
    let mut rollback_bytes = 0u64;
    let all_paths: Vec<_> = all.iter().map(|p| safe_join(root, p)).collect::<Result<_, _>>()?;
    platform_fs::preflight_targets(root, &all_paths)?;
    for p in &all {
        let live = safe_join(root, p)?;
        match fs::symlink_metadata(&live) {
            Ok(meta) => {
                rollback_bytes = platform_fs::checked_add(rollback_bytes, meta.len())?;
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(format!("Ошибка предварительной проверки управляемого файла {p}: {e}")),
        }
    }
    platform_fs::require_free_space(root, rollback_bytes.saturating_mul(2))?;
    let mut entries = Vec::new();
    for p in all {
        let live = safe_join(root, &p)?;
        platform_fs::check_target(root, &live)?;
        // На ранее неуправляемый путь теперь есть ссылка. Находящийся там файл игрока
        // не должен незаметно заменяться новым релизом.
        let was_managed = previous.as_ref().is_some_and(|old| old.installed.contains(&p));
        if !was_managed && live.exists() {
            return Err(format!("Незарегистрированный пользовательский файл конфликтует с новым управляемым путём: {p}"));
        }
        let digest = match fs::symlink_metadata(&live) {
            Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => {
                let destination = safe_join(&back, &p)?;
                file_ownership::ensure_no_symlinks(root, &destination)?;
                copy_durable(&live, &destination)?;
                let old_hash = hash(&live)?;
                if hash(&destination)? != old_hash { return Err(format!("Ошибка: «проверка резервной копии»: {p}")); }
                Some(old_hash)
            },
            Ok(_) => return Err(format!("Управляемый целевой объект не является обычным файлом: {p}")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.to_string()),
        };
        entries.push(Backup { path: p.clone(), old_sha256: digest,
            new_sha256: if new_paths.contains(p.as_str()) { expected(&next, &p).map(|(sha,_)| sha.to_owned()) } else { None } });
    }
    sync_dir(&back)?;
    if let Some(ref old) = previous {
        // Восстановление может заменять повреждённые ВЫБРАННЫЕ файлы только при неизменном наборе.
        // Смена пресетов не должна удалять локально изменённый JAR.
        let repairing_same_selection = old.manifest.signature.as_ref().map(|s| &s.signature)
            == next.manifest.signature.as_ref().map(|s| &s.signature) && old.preset == next.preset;
        if !repairing_same_selection && !verify_installed(root, old)? {
            return Err("Предыдущий активный релиз изменился во время резервного копирования; удаление изменённых управляемых файлов отклонено".into());
        }
    }
    let prior_generation = journal(root)?.map_or(0, |j| j.generation);
    let mut j = Journal { schema: SCHEMA, generation: prior_generation + 1, state: "switching".into(),
        previous, next: next.clone(), backup_id, entries };
    verify_journal(root, &j, key)?;
    // Устойчивый барьер опережающей записи: до его успеха ни один рабочий байт не изменяется.
    write_slot(root, "switch", j.generation, &j)?;
    let result = (|| -> Result<(), String> {
        for e in &j.entries {
            let target = safe_join(root, &e.path)?;
            if e.new_sha256.is_some() {
                // Повторное использование не записывает данные в рабочее дерево. Перепроверьте файл непосредственно
                // перед переключением: он мог измениться после предварительной проверки.
                if reusable_file(root,j.previous.as_ref(),&j.next,&e.path)? {continue}
                let staged = safe_join(stage, &e.path)?;
                switch_file(root, &staged, &target)?;
            } else if target.exists() {
                platform_fs::check_target(root, &target)?;
                fs::remove_file(&target).map_err(|e| format!("Удаление зарегистрированного устаревшего файла: {e}"))?;
                if let Some(parent) = target.parent() { sync_dir(parent)?; }
            }
        }
        if !verify_installed(root, &next)? { return Err("Набор установленного клиента не прошёл проверку после переключения".into()); }
        let generation = pointer(root)?.generation + 1;
        write_slot(root, "active", generation, &Pointer { schema: SCHEMA, generation, active: Some(next.clone()) })?;
        // Сохраняйте предыдущий ИСПРАВНЫЙ релиз до публикации завершения.
        // Восстановление не должно подменять действительную контрольную точку A → B повреждёнными
        // байтами B → B до восстановления. Восстановление после сбоя подчиняется тому же правилу.
        j.state = "complete".into(); j.generation += 1;
        persist_rollback_checkpoint(root, &j, key)?;
        write_slot(root, "switch", j.generation, &j)?;
        release_generations::accept(root,&next.manifest)?;
        crate::trust_policy::accept(root,&next.manifest,key)?;
        Ok(())
    })();
    if let Err(err) = result {
        // При ошибке восстановления (диск заполнен, файл заблокирован) сохраняйте журнал и старые
        // резервные копии без изменений. Следующий запуск повторит восстановление до выполнения игры.
        match recover_locked(root, key) {
            Ok(()) => Err(format!("Переключение релиза клиента не удалось; предыдущая установка восстановлена: {err}")),
            Err(recovery) => Err(format!("Ошибка переключения клиента: {err}; восстановление ещё не завершено: {recovery}")),
        }
    } else { Ok(()) }
}

/// Подготовьте все выбранные файлы, включая попадания из офлайн-кэша, проверьте весь
/// набор и фиксируйте его только после проверки SHA-256 каждого обязательного файла.
pub async fn install(manifest: &Manifest, root: &Path, key: &str,
    sink: Option<ProgressSink>, operation_id: String, control: watch::Receiver<Directive>, preset:Option<String>) -> Result<DownloadResult, String> {
    verify_manifest_signature(manifest, key)?;
    file_ownership::validate_download_targets(manifest)?;
    let plan=resolved_download_0246::resolve(manifest,preset.as_deref())?;
    let selected=plan.selected_paths.clone();
    recover(root, key).await?;
    let root = root.canonicalize().map_err(|e| e.to_string())?;
    release_generations::check(&root,manifest)?;
    crate::trust_policy::check(&root,manifest,key)?;
    // Подготавливайте только изменившиеся байты. Журнал и откат охватывают полный
    // итоговый управляемый набор, а не только переданные в этой операции файлы.
    let previous=pointer(&root)?.active;
    if let Some(ref old)=previous {
        validate_release(old,key)?;
        let same_selection = old.manifest.signature.as_ref().map(|s| &s.signature)
            == manifest.signature.as_ref().map(|s| &s.signature) && old.preset == preset;
        if !same_selection && !verify_installed(&root,old)? {
            return Err("Предыдущий активный релиз изменён; восстановите его перед переключением подписанных компонентов".into());
        }
    }
    // До сетевых запросов откажите, если новый выбранный подписанный путь займёт
    // существующий файл игрока. При фиксации повторите проверку под блокировкой.
    for f in &plan.files {
        if previous.as_ref().is_some_and(|old|old.installed.contains(&f.path)){continue}
        let target=safe_join(&root,&f.path)?;
        file_ownership::ensure_no_symlinks(&root,&target)?;
        match fs::symlink_metadata(&target) {
            Ok(_) => return Err(format!("Незарегистрированный пользовательский файл конфликтует с новым управляемым путём: {}",f.path)),
            Err(e) if e.kind()==std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(format!("Не удалось проверить разрешённый путь {}: {e}",f.path)),
        }
    }
    let desired=Release{manifest:manifest.clone(),installed:plan.files.iter().map(|f|f.path.clone()).collect(),
        id:format!("{:032x}",rand::random::<u128>()),preset:preset.clone(),plan_sha256:Some(plan.sha256.clone())};
    let mut reused=BTreeSet::new();
    for file in &plan.files {
        if reusable_file(&root,previous.as_ref(),&desired,&file.path)? { reused.insert(file.path.clone()); }
    }
    // Идентификатор операции создаётся durable_downloads, но не используйте его исходное
    // значение как путь файловой системы: устойчивые журналы могли быть изменены пользователем.
    let stage_id = hex::encode(Sha256::digest(operation_id.as_bytes()));
    let work = base(&root).join("work").join(&stage_id);
    let stage = work.join("files");
    safe_dir(&root, &stage)?;
    // Проверьте свободное место ДО начала подготовки нескольких гигабайт.
    // Уже проверенные подготовленные байты не нужно резервировать повторно; при
    // параллельной доставке могут сосуществовать до шести активных копий .part/кэша.
    let mut required_stage = 0u64;
    let mut largest_pending = Vec::new();
    for f in &manifest.files {
        if !selected.contains(&f.path) || reused.contains(&f.path) { continue; }
        let path = safe_join(&stage, &f.path)?;
        file_ownership::ensure_no_symlinks(&root, &path)?;
        let live = safe_join(&root, &f.path)?;
        file_ownership::ensure_no_symlinks(&root, &live)?;
        if manifest.schema_version == "2.0" && file_ownership::effective_ownership(f) == "optional" &&
            !file_ownership::must_verify(manifest, &f.path) && !path.exists() && !live.exists() {
            continue;
        }
        if !matches_digest_async(&path, &f.sha256, f.size).await {
            required_stage = platform_fs::checked_add(required_stage, f.size)?;
            largest_pending.push(f.size);
        }
    }
    largest_pending.sort_unstable_by(|a,b| b.cmp(a));
    let mut inflight_space = 0u64;
    for size in largest_pending.into_iter().take(DownloadLimits::default().global) {
        inflight_space = platform_fs::checked_add(inflight_space, size)?;
    }
    platform_fs::require_free_space(&root, platform_fs::checked_add(required_stage, inflight_space)?)?;
    // Планировщик всегда проверяет SHA-256 подготовленных файлов, кэша и сетевых данных.
    // Ранее управляемые неизменённые файлы не требуют копирования или передачи по сети.
    // Неучтённый файл никогда автоматически не считается попаданием в кэш.
    let to_download:std::collections::HashSet<String>=selected.iter().filter(|p|!reused.contains(*p)).cloned().collect();
    let last_progress:Arc<Mutex<Option<crate::download_scheduler::DownloadProgress>>> = Arc::new(Mutex::new(None));
    let relay: Option<ProgressSink> = sink.clone().map(|output| {
        let latest = Arc::clone(&last_progress);
        Arc::new(move |event: crate::download_scheduler::DownloadProgress| {
            if let Ok(mut guard) = latest.lock() { *guard = Some(event.clone()); }
            output(event);
        }) as ProgressSink
    });
    let mut result = download_scheduler::run_selected(manifest, &stage, DownloadLimits::default(), relay, operation_id, control.clone(), &to_download).await?;
    let report_phase = |phase: &str| {
        if let (Some(output), Ok(guard)) = (&sink, last_progress.lock()) {
            if let Some(previous) = guard.as_ref() {
                let mut event = previous.clone();
                event.phase = phase.to_string();
                event.eta_seconds = None;
                event.speed_bytes_per_second = 0;
                output(event);
            }
        }
    };
    // Отличайте повторное использование байтов после проверки от передач из сети или кэша.
    result.skipped += reused.len();
    for f in &plan.files {
        if reused.contains(&f.path) {
            result.bytes_reused = platform_fs::checked_add(result.bytes_reused,f.size)?;
        }
    }
    if *control.borrow() != Directive::Running || result.failed != 0 { return Ok(result); }
    report_phase("verifying");
    let mut installed = Vec::new();
    for f in &plan.files {
        if reused.contains(&f.path) {installed.push(f.path.clone());continue;}
        let path = safe_join(&stage, &f.path)?;
        let optional_absent = manifest.schema_version == "2.0" && manifest.files.iter().find(|x|x.path==f.path)
            .is_some_and(|x|file_ownership::effective_ownership(x)=="optional" && !file_ownership::must_verify(manifest,&f.path))
            && !path.exists();
        if optional_absent {continue}
        if !matches_digest_async(&path, &f.sha256, f.size).await { return Err(format!("Подготовленный файл клиента не прошёл проверку SHA-256: {}",f.path)); }
        installed.push(f.path.clone());
    }
    if *control.borrow() != Directive::Running { return Ok(result); }
    report_phase("publishing");
    let next = Release {installed, ..desired};
    let key = key.to_owned();
    let restore_root = root.clone(); let restore_key = key.clone();
    if let Err(error) = crate::component_catalog_0241::spawn_blocking_with_permissions_0392(move || commit(&root, next, &key, &stage))
        .await.map_err(|e| e.to_string()).and_then(|r| r) {
        report_phase("failed");
        return Err(error);
    }
    // Не оставляйте вновь активированный релиз, если пользователь отменил или
    // приостановил операцию после начала необратимой фазы переключения. Само переключение
    // необходимо завершить, затем применить ту же устойчивую процедуру отката.
    if *control.borrow() != Directive::Running && manifest.game_release_generation == 0 {
        rollback(&restore_root, &restore_key).await?;
    }
    report_phase(match *control.borrow() {
        Directive::Running => "completed", Directive::Paused => "paused", Directive::Cancelled => "cancelled"
    });
    Ok(result)
}


/// Принимайте только проверенные побайтово файлы из независимо сформированного промежуточного
/// пакета. Используется обычная устойчивая фиксация релиза, но НИКОГДА не запрашиваются
/// URL файлов манифеста. Это мост E2E от установки клиента к выбранному нативному
/// плану Runtime, а не универсальный API присвоения неучтённых файлов.
pub async fn adopt_verified_staged(manifest:&Manifest, source:&Path, root:&Path,
    key:&str, preset:Option<String>) -> Result<(usize,String),String> {
    verify_manifest_signature(manifest,key)?;
    file_ownership::validate_download_targets(manifest)?;
    let plan=resolved_download_0246::resolve(manifest,preset.as_deref())?;
    if plan.files.is_empty() {return Err("Подготовленный набор не содержит файлов для установки".into())}
    let source=source.canonicalize().map_err(|e|format!("Проверенный источник недоступен: {e}"))?;
    fs::create_dir_all(root).map_err(|e|format!("Создание корневого каталога Runtime: {e}"))?;
    let root=root.canonicalize().map_err(|e|format!("Корневой каталог Runtime недоступен: {e}"))?;
    if root.starts_with(&source) || source.starts_with(&root) {
        return Err("Источник и корневой каталог транзакционного Runtime не должны пересекаться".into());
    }
    recover(&root,key).await?;
    release_generations::check(&root,manifest)?;
    crate::trust_policy::check(&root,manifest,key)?;
    if pointer(&root)?.active.is_some() {
        return Err("Для автономного применения подготовленной сборки требуется новый пустой корневой каталог релиза Runtime".into());
    }
    // Эксклюзивная блокировка переключения удерживается при фиксации; ни неучтённый
    // рабочий файл, ни изменённый подготовленный файл нельзя незаметно принять.
    let id=format!("{:032x}",rand::random::<u128>());
    let stage=base(&root).join("work").join(&id).join("files");
    safe_dir(&root,&stage)?;
    for f in &plan.files {
        let input=safe_join(&source,&f.path)?;
        file_ownership::ensure_no_symlinks(&source,&input)?;
        if !matches_digest(&input,&f.sha256,f.size) {
            return Err(format!("Хеш подготовленного автономного источника не совпадает: {}",f.path));
        }
        let live=safe_join(&root,&f.path)?;
        file_ownership::ensure_no_symlinks(&root,&live)?;
        if fs::symlink_metadata(&live).is_ok() {
            return Err(format!("Неучтённый файл Runtime конфликтует с выбранным подписанным путём: {}",f.path));
        }
        let output=safe_join(&stage,&f.path)?;
        if let Some(parent)=output.parent() {safe_dir(&root,parent)?;}
        file_ownership::ensure_no_symlinks(&root,&output)?;
        fs::copy(&input,&output).map_err(|e|format!("Автономная подготовка {}: {e}",f.path))?;
        if !matches_digest(&output,&f.sha256,f.size) {
            return Err(format!("При автономной подготовке изменились подписанные байты: {}",f.path));
        }
    }
    let count=plan.files.len();
    let digest=plan.sha256.clone();
    let desired=Release{manifest:manifest.clone(),
        installed:plan.files.iter().map(|f|f.path.clone()).collect(),
        id,preset,plan_sha256:Some(digest.clone())};
    let key=key.to_owned();
    crate::component_catalog_0241::spawn_blocking_with_permissions_0392(move ||commit(&root,desired,&key,&stage))
        .await.map_err(|e|e.to_string())??;
    Ok((count,digest))
}

/// Явный откат последнего зафиксированного релиза. Восстанавливаются только
/// зарегистрированные управляемые пути; неуправляемые файлы игрока не перечисляются.
pub async fn rollback(root: &Path, key: &str) -> Result<(), String> {
    let root = root.to_path_buf(); let key = key.to_owned();
    crate::component_catalog_0241::spawn_blocking_with_permissions_0392(move || {
        let _guard = lock(&root)?;
        let root = root.canonicalize().map_err(|e| e.to_string())?;
        recover_locked(&root, &key)?;
        let mut j = last_known_good(&root)?.ok_or("Отсутствует последняя подтверждённо исправная версия клиента")?;
        verify_journal(&root, &j, &key)?;
        if j.previous.is_none() {
            return Err("Отсутствует предыдущий работоспособный релиз клиента для отката".into());
        }
        // Во время восстановления повреждённые управляемые байты могли быть сохранены в резервную копию,
        // чтобы пережить сбой неудачной попытки исправления. Эти байты НЕ подходят как
        // последняя исправная версия, поэтому их нельзя предлагать пользователю для отката.
        if let Some(ref old)=j.previous {
            for p in &old.installed {
                let backup=safe_join(&backup_dir(&root,&j.backup_id),p)?;
                file_ownership::ensure_no_symlinks(&root,&backup)?;
                let (sha,size)=expected(old,p).ok_or("Отсутствует предыдущий подписанный файл")?;
                if !matches_digest(&backup,sha,size) {
                    return Err(format!("Откат отклонён: предыдущий подписанный файл уже повреждён: {p}"));
                }
            }
        }
        let active = pointer(&root)?.active.ok_or("Нет активного релиза")?;
        if active.manifest.game_release_generation > 0 { return Err("Для отката игры требуется новый подписанный gameReleaseGeneration; опубликуйте прежнее содержимое как новый релиз".into()); }
        if active.id != j.next.id { return Err("Последняя работоспособная версия не соответствует предыдущему активному релизу".into()); }
        if !verify_installed(&root, &active)? { return Err("Текущий релиз изменён; перезапись локальных изменений отклонена".into()); }
        // Публикуйте намерение переключения до первого восстановления, чтобы отключение
        // питания во время явного отката также можно было исправить.
        j.state = "reverting".into();
        j.generation = journal(&root)?.map_or(0, |current| current.generation) + 1;
        write_slot(&root, "switch", j.generation, &j)?;
        restore(&root, &j)?;
        j.state = "complete".into(); j.generation += 1;
        write_slot(&root, "switch", j.generation, &j)?;
        Ok(())
    }).await.map_err(|e| e.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign_manifest;
    use serde_json::json;
    fn fixture(root: &Path, v: &str, files: &[(&str, &[u8])]) -> (Manifest, String) {
        let arr: Vec<_> = files.iter().map(|(path, bytes)| json!({"path":path,"size":bytes.len(),"sha256":hex::encode(Sha256::digest(bytes)),
            "url":"http://127.0.0.1:9/launcher","required":true,"ownership":"managed"})).collect();
        let spec = json!({"projectId":"test","id":"default","name":"Default","description":"","loader":"vanilla","preset":"","isDefault":true});
        let profile_digest = hex::encode(Sha256::digest(b"test\0default\0Default\0\0vanilla\0\0true"));
        let mut m: Manifest = serde_json::from_value(json!({"schemaVersion":"2.0","projectId":"test","profileId":"default","channel":"stable",
            "version":v,"createdAt":"2026-10-19T00:00:00Z","minecraft":{"version":"1.20.4","loader":"vanilla"},
            "runtime":{"java":{"majorVersion":17,"distribution":"temurin"}},"files":arr,
            "profileSnapshot":{"schemaVersion":"2.0","revision":1,"digest":profile_digest,"spec":spec}})).unwrap();
        let key = sign_manifest(&mut m, &"1a".repeat(32), "2026-10-19T00:00:00Z").unwrap();
        fs::create_dir_all(root).unwrap();
        (m,key)
    }
    fn staged(root: &Path, manifest: &Manifest, bytes: &[(&str, &[u8])]) -> PathBuf {
        let dir = base(root).join("test-staging");
        fs::create_dir_all(&dir).unwrap();
        for (path, contents) in bytes {
            let dest = safe_join(&dir,path).unwrap();
            fs::create_dir_all(dest.parent().unwrap()).unwrap();
            fs::write(dest, contents).unwrap();
        }
        assert_eq!(manifest.files.len(), bytes.len());
        dir
    }
    // Новый подписанный набор может удалить старые необязательные JAR. Никакие другие файлы
    // в mods/, config/, saves/ и настройках игрока не должны удаляться переключением или
    // обратным действием, включая пользовательские моды, не указанные ни в одном манифесте.
    #[tokio::test]
    async fn update_and_rollback_touch_untracked_player_files_0393() {
        let root=std::env::temp_dir().join(format!("nl-player-update-0393-{}-{:x}",std::process::id(),rand::random::<u64>()));
        let (old,key)=fixture(&root,"0.39.2",&[("mods/old.jar",b"SIGNED_OLD"),("libraries/base.jar",b"BASE")]);
        let first=Release{manifest:old.clone(),installed:old.files.iter().map(|f|f.path.clone()).collect(),
            id:format!("{:032x}",1),preset:None,plan_sha256:None};
        commit(&root,first,&key,&staged(&root,&old,&[("mods/old.jar",b"SIGNED_OLD"),("libraries/base.jar",b"BASE")])).unwrap();
        let player=[("mods/my-own.jar",b"USER_MOD".as_slice()),("config/custom.toml",b"USER_CONFIG".as_slice()),
            ("saves/world/level.dat",b"USER_WORLD".as_slice()),("options.txt",b"PLAYER_SETTINGS".as_slice())];
        for (path,bytes) in player {let target=safe_join(&root,path).unwrap();fs::create_dir_all(target.parent().unwrap()).unwrap();fs::write(target,bytes).unwrap();}
        let (new,_) = fixture(&root,"0.39.3",&[("mods/new.jar",b"SIGNED_NEW"),("libraries/base.jar",b"BASE")]);
        let next=Release{manifest:new.clone(),installed:new.files.iter().map(|f|f.path.clone()).collect(),
            id:format!("{:032x}",2),preset:None,plan_sha256:None};
        commit(&root,next,&key,&staged(&root,&new,&[("mods/new.jar",b"SIGNED_NEW"),("libraries/base.jar",b"BASE")])).unwrap();
        assert!(!root.join("mods/old.jar").exists());
        assert_eq!(fs::read(root.join("mods/new.jar")).unwrap(),b"SIGNED_NEW");
        for (path,bytes) in player {assert_eq!(fs::read(root.join(path)).unwrap(),bytes,"Пользовательский файл изменён: {path}");}
        rollback(&root,&key).await.unwrap();
        assert_eq!(fs::read(root.join("mods/old.jar")).unwrap(),b"SIGNED_OLD");
        assert!(!root.join("mods/new.jar").exists());
        for (path,bytes) in player {assert_eq!(fs::read(root.join(path)).unwrap(),bytes,"Откат изменил пользовательский файл: {path}");}
        let _=fs::remove_dir_all(&root);
    }
    #[test]
    fn update_fails_closed_on_user_owned_mod_collision_0393() {
        let root=std::env::temp_dir().join(format!("nl-player-collision-0393-{}-{:x}",std::process::id(),rand::random::<u64>()));
        let (old,key)=fixture(&root,"0.39.2",&[("mods/old.jar",b"OLD")]);
        let first=Release{manifest:old.clone(),installed:vec!["mods/old.jar".into()],
            id:format!("{:032x}",3),preset:None,plan_sha256:None};
        commit(&root,first,&key,&staged(&root,&old,&[("mods/old.jar",b"OLD")])).unwrap();
        fs::write(root.join("mods/custom.jar"),b"PLAYER_FILE").unwrap();
        let (new,_) = fixture(&root,"0.39.3",&[("mods/custom.jar",b"SIGNED")]);
        let next=Release{manifest:new.clone(),installed:vec!["mods/custom.jar".into()],
            id:format!("{:032x}",4),preset:None,plan_sha256:None};
        let error=commit(&root,next,&key,&staged(&root,&new,&[("mods/custom.jar",b"SIGNED")])).unwrap_err();
        assert!(error.contains("Незарегистрированный пользовательский файл"),"{error}");
        assert_eq!(fs::read(root.join("mods/custom.jar")).unwrap(),b"PLAYER_FILE");
        assert_eq!(fs::read(root.join("mods/old.jar")).unwrap(),b"OLD");
        let _=fs::remove_dir_all(root);
    }
    #[tokio::test]
    async fn offline_staged_adoption_commits_exact_verified_bytes_without_network() {
        let parent=std::env::temp_dir().join(format!("nl-offline-0348-{}-{:x}",std::process::id(),rand::random::<u64>()));
        let root=parent.join("runtime");
        let source=parent.join("downloaded-and-cli-verified");
        let (manifest,key)=fixture(&root,"0.34.8",&[("mods/a.jar",b"SIGNED_A"),("mods/b.jar",b"SIGNED_B")]);
        fs::create_dir_all(source.join("mods")).unwrap();
        fs::write(source.join("mods/a.jar"),b"SIGNED_A").unwrap();
        fs::write(source.join("mods/b.jar"),b"SIGNED_B").unwrap();
        let (count,plan)=adopt_verified_staged(&manifest,&source,&root,&key,None).await.unwrap();
        assert_eq!(count,2);
        assert_eq!(plan.len(),64);
        assert_eq!(fs::read(root.join("mods/a.jar")).unwrap(),b"SIGNED_A");
        ensure_active_preset(&manifest,&root,&key,None).await.unwrap();
        assert!(adopt_verified_staged(&manifest,&source,&root,&key,None).await.is_err());
        let _=fs::remove_dir_all(parent);
    }
    #[tokio::test]
    async fn offline_staged_adoption_rejects_corrupted_source_without_publishing() {
        let parent=std::env::temp_dir().join(format!("nl-offline-bad-0348-{}-{:x}",std::process::id(),rand::random::<u64>()));
        let root=parent.join("runtime");
        let source=parent.join("verified-download");
        let (manifest,key)=fixture(&root,"0.34.8",&[("mods/a.jar",b"SIGNED")]);
        fs::create_dir_all(source.join("mods")).unwrap();
        fs::write(source.join("mods/a.jar"),b"CORRUPTED").unwrap();
        let error=adopt_verified_staged(&manifest,&source,&root,&key,None).await.unwrap_err();
        assert!(error.contains("Хеш подготовленного автономного источника не совпадает"),"{error}");
        assert!(pointer(&root).unwrap().active.is_none());
        assert!(!root.join("mods/a.jar").exists());
        let _=fs::remove_dir_all(parent);
    }
    fn signed_optional_fixture_0246(root:&Path)->(Manifest,String){
        let mut m:Manifest=serde_json::from_str(include_str!("../tests/fixtures/catalog_actions_go_signed.json")).unwrap();
        let catalog=m.component_catalog.as_mut().unwrap();
        // Тестовый сценарий должен работать на всех ОС, даже если в эталонном манифесте
        // указаны необязательные условия, характерные для Linux.
        for component in &mut catalog.components {component.conditions=None;}
        catalog.digest=crate::component_actions_0245::digest_v5(catalog);
        for f in &mut m.files {
            let bytes=match f.path.as_str(){
                "mods/core.jar"=>b"CORE".as_slice(),
                "mods/sodium.jar"=>b"SODIUM".as_slice(),
                "mods/indium.jar"=>b"INDIUM".as_slice(),
                "mods/shader.jar"=>b"SHADER".as_slice(),
                _=>panic!("неожиданный путь в тесте"),
            };
            f.sha256=hex::encode(Sha256::digest(bytes));
            f.size=bytes.len() as u64;
        }
        let key=sign_manifest(&mut m,&"1a".repeat(32),"2026-10-20T00:00:00Z").unwrap();
        fs::create_dir_all(root).unwrap();
        (m,key)
    }
    fn release_from_plan_0246(m:&Manifest,preset:&str,id:u128)->Release{
        let plan=resolved_download_0246::resolve(m,Some(preset)).unwrap();
        Release{manifest:m.clone(),installed:plan.files.iter().map(|f|f.path.clone()).collect(),
            id:format!("{id:032x}"),preset:Some(preset.into()),plan_sha256:Some(plan.sha256)}
    }
    #[test]
    fn user_collision_is_preserved_only_after_explicit_verified_confirmation_0359(){
        let root=std::env::temp_dir().join(format!("nl-conflicts-0359-{}-{:x}",std::process::id(),rand::random::<u64>()));
        let (m,key)=fixture(&root,"new",&[("mods/player.jar",b"SIGNED")]);
        fs::create_dir_all(root.join("mods")).unwrap();
        fs::write(root.join("mods/player.jar"),b"MY CUSTOM CONTENT").unwrap();
        let preview=preview_player_conflicts_0359(&m,&root,&key,None).unwrap();
        assert_eq!(preview.files.len(),1);
        assert!(preview.archive_directory.is_none());
        assert_eq!(fs::read(root.join("mods/player.jar")).unwrap(),b"MY CUSTOM CONTENT");
        let mut outdated=preview.files.clone();outdated[0].sha256="0".repeat(64);
        assert!(preserve_player_conflicts_0359(&m,&root,&key,None,&outdated).is_err());
        assert_eq!(fs::read(root.join("mods/player.jar")).unwrap(),b"MY CUSTOM CONTENT");
        let result=preserve_player_conflicts_0359(&m,&root,&key,None,&preview.files).unwrap();
        let archived=PathBuf::from(result.archive_directory.unwrap());
        assert!(!root.join("mods/player.jar").exists());
        assert_eq!(fs::read(archived.join("mods/player.jar")).unwrap(),b"MY CUSTOM CONTENT");
        assert!(archived.join("index.json").is_file());
        commit(&root,Release{manifest:m.clone(),installed:vec!["mods/player.jar".into()],id:format!("{:032x}",6359),preset:None,plan_sha256:None},&key,&staged(&root,&m,&[("mods/player.jar",b"SIGNED")])).unwrap();
        assert_eq!(fs::read(root.join("mods/player.jar")).unwrap(),b"SIGNED");
        assert_eq!(fs::read(archived.join("mods/player.jar")).unwrap(),b"MY CUSTOM CONTENT");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn changed_files_or_symlink_collisions_fail_closed_0359(){
        let root=std::env::temp_dir().join(format!("nl-conflict-race-0359-{}-{:x}",std::process::id(),rand::random::<u64>()));
        let (m,key)=fixture(&root,"new",&[("mods/player.jar",b"SIGNED")]);
        fs::create_dir_all(root.join("mods")).unwrap();
        fs::write(root.join("mods/player.jar"),b"PLAYER1").unwrap();
        let preview=preview_player_conflicts_0359(&m,&root,&key,None).unwrap();
        fs::write(root.join("mods/player.jar"),b"PLAYER2").unwrap();
        assert!(preserve_player_conflicts_0359(&m,&root,&key,None,&preview.files).is_err());
        assert_eq!(fs::read(root.join("mods/player.jar")).unwrap(),b"PLAYER2");
        #[cfg(unix)]{
            use std::os::unix::fs::symlink;
            let outside=root.join("outside.txt");fs::write(&outside,b"DON'T TOUCH").unwrap();
            fs::remove_file(root.join("mods/player.jar")).unwrap();
            symlink(&outside,root.join("mods/player.jar")).unwrap();
            assert!(preview_player_conflicts_0359(&m,&root,&key,None).is_err());
            assert_eq!(fs::read(outside).unwrap(),b"DON'T TOUCH");
        }
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn active_selection_02410_is_loaded_from_verified_release_pointer_not_settings(){
        let root=std::env::temp_dir().join(format!("nl-ported-selection-{}-{:x}",std::process::id(),rand::random::<u64>()));
        let (manifest,key)=signed_optional_fixture_0246(&root);
        let initial=release_from_plan_0246(&manifest,"minimal",101);
        let stage=base(&root).join("test-initial");
        fs::create_dir_all(stage.join("mods")).unwrap();
        fs::write(stage.join("mods/core.jar"),b"CORE").unwrap();
        commit(&root,initial,&key,&stage).unwrap();
        let (recorded,preset)=verified_active_selection_02410(&root,&key).unwrap().unwrap();
        assert_eq!(recorded.signature.as_ref().unwrap().signature,manifest.signature.as_ref().unwrap().signature);
        assert_eq!(preset.as_deref(),Some("minimal"));
        // Изменённые пользователем байты нельзя экспортировать как установленный
        // подписанный вариант, даже если сам указатель действителен.
        fs::write(root.join("mods/core.jar"),b"TAMPERED").unwrap();
        assert!(verified_active_selection_02410(&root,&key).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn v5_resolved_plan_reuses_unchanged_bytes_and_rolls_back_only_owned_paths_0246(){
        let root=std::env::temp_dir().join(format!("nl-plan-0246-{}-{:x}",std::process::id(),rand::random::<u64>()));
        let (m,key)=signed_optional_fixture_0246(&root);
        let first=release_from_plan_0246(&m,"minimal",123);
        let stage_one=base(&root).join("test-minimal");
        fs::create_dir_all(stage_one.join("mods")).unwrap();
        fs::write(stage_one.join("mods/core.jar"),b"CORE").unwrap();
        commit(&root,first,&key,&stage_one).unwrap();
        fs::write(root.join("mods/player-custom.jar"),b"PLAYER").unwrap();
        #[cfg(unix)]
        let inode_before={use std::os::unix::fs::MetadataExt;fs::metadata(root.join("mods/core.jar")).unwrap().ino()};
        // Подготавливается только изменённая часть: неизменённое ядро проверяется
        // по записи предыдущего релиза, а не копируется или скачивается.
        let stage_two=base(&root).join("test-quality");
        fs::create_dir_all(stage_two.join("mods")).unwrap();
        fs::write(stage_two.join("mods/sodium.jar"),b"SODIUM").unwrap();
        fs::write(stage_two.join("mods/shader.jar"),b"SHADER").unwrap();
        let next=release_from_plan_0246(&m,"quality",124);
        commit(&root,next,&key,&stage_two).unwrap();
        assert_eq!(fs::read(root.join("mods/core.jar")).unwrap(),b"CORE");
        #[cfg(unix)]{
            use std::os::unix::fs::MetadataExt;
            assert_eq!(fs::metadata(root.join("mods/core.jar")).unwrap().ino(),inode_before,
                "Неизменённый управляемый файл не должен заменяться");
        }
        assert_eq!(fs::read(root.join("mods/sodium.jar")).unwrap(),b"SODIUM");
        assert_eq!(fs::read(root.join("mods/shader.jar")).unwrap(),b"SHADER");
        assert!(!root.join("mods/indium.jar").exists(),"операция с файлами исключила подписанный, но не выбранный файл");
        let active=pointer(&root).unwrap().active.unwrap();
        validate_release(&active,&key).unwrap();
        let mut tampered=active.clone();tampered.plan_sha256=Some("f".repeat(64));
        assert!(validate_release(&tampered,&key).unwrap_err().contains("Не совпадает идентификатор установленного плана запуска"));
        rollback(&root,&key).await.unwrap();
        assert!(!root.join("mods/shader.jar").exists());
        assert!(!root.join("mods/sodium.jar").exists());
        assert_eq!(fs::read(root.join("mods/core.jar")).unwrap(),b"CORE");
        assert_eq!(fs::read(root.join("mods/player-custom.jar")).unwrap(),b"PLAYER");
        fs::remove_dir_all(root).unwrap();
    }
    #[tokio::test]
    async fn installer_uses_only_resolved_delta_and_checks_real_selected_files_0246(){
        let root=std::env::temp_dir().join(format!("nl-install-0246-{}-{:x}",std::process::id(),rand::random::<u64>()));
        let (m,key)=signed_optional_fixture_0246(&root);
        let stage_for=|op:&str|base(&root).join("work").join(hex::encode(Sha256::digest(op.as_bytes()))).join("files");
        let first_stage=stage_for("minimal-0246");
        fs::create_dir_all(first_stage.join("mods")).unwrap();
        fs::write(first_stage.join("mods/core.jar"),b"CORE").unwrap();
        let (_,running)=watch::channel(Directive::Running);
        let first=install(&m,&root,&key,None,"minimal-0246".into(),running,Some("minimal".into())).await.unwrap();
        assert_eq!(first.failed,0);
        assert!(root.join("mods/core.jar").exists());
        assert!(!root.join("mods/sodium.jar").exists());
        let second_stage=stage_for("quality-0246");
        fs::create_dir_all(second_stage.join("mods")).unwrap();
        fs::write(second_stage.join("mods/sodium.jar"),b"SODIUM").unwrap();
        fs::write(second_stage.join("mods/shader.jar"),b"SHADER").unwrap();
        let (_,running)=watch::channel(Directive::Running);
        let second=install(&m,&root,&key,None,"quality-0246".into(),running,Some("quality".into())).await.unwrap();
        assert_eq!(second.failed,0);
        assert!(second.skipped>=1,"ранее проверенное ядро должно использоваться повторно");
        assert!(second.bytes_reused>=4,"байты проверенного ядра должны учитываться как повторно использованные");
        let checks=crate::check_files_with_preset(&m,&root,Some("quality")).await.unwrap();
        assert_eq!(checks.len(),3);
        assert!(checks.iter().all(|x|x.status=="ok"));
        assert!(!root.join("mods/indium.jar").exists());
        rollback(&root,&key).await.unwrap();
        assert_eq!(fs::read(root.join("mods/core.jar")).unwrap(),b"CORE");
        assert!(!root.join("mods/sodium.jar").exists());
        assert!(!root.join("mods/shader.jar").exists());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn exclusive_release_lock_is_released_even_with_duplicate_descriptor() {
        let root = std::env::temp_dir().join(format!("nl-lock-{}-{:x}", std::process::id(), rand::random::<u64>()));
        let guard = lock(&root).unwrap();
        let inherited = guard.0.try_clone().unwrap();
        assert!(lock(&root).is_err());
        drop(guard);
        let next = lock(&root).expect("exclusive release lock must end with its owner");
        drop(next);
        drop(inherited);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn deselect_must_not_delete_locally_modified_previous_component_0246(){
        let root=std::env::temp_dir().join(format!("nl-retire-0246-{}-{:x}",std::process::id(),rand::random::<u64>()));
        let (m,key)=signed_optional_fixture_0246(&root);
        let quality=release_from_plan_0246(&m,"quality",801);
        let stage=base(&root).join("staging-quality");
        fs::create_dir_all(stage.join("mods")).unwrap();
        for (p,body) in [("core.jar",b"CORE".as_slice()),("sodium.jar",b"SODIUM".as_slice()),("shader.jar",b"SHADER".as_slice())]{
            fs::write(stage.join("mods").join(p),body).unwrap();
        }
        commit(&root,quality,&key,&stage).unwrap();
        fs::write(root.join("mods/sodium.jar"),b"PLAYER_EDIT").unwrap();
        let minimal=release_from_plan_0246(&m,"minimal",802);
        let err=commit(&root,minimal,&key,&stage).unwrap_err();
        assert!(err.contains("Предыдущий активный релиз изменился"),"{err}");
        assert_eq!(fs::read(root.join("mods/sodium.jar")).unwrap(),b"PLAYER_EDIT");
        assert_eq!(pointer(&root).unwrap().active.unwrap().preset.as_deref(),Some("quality"));
        fs::remove_dir_all(root).unwrap();
    }
    #[tokio::test]
    async fn repair_same_signed_selection_restores_corrupted_owned_file_0246(){
        let root=std::env::temp_dir().join(format!("nl-repair-0246-{}-{:x}",std::process::id(),rand::random::<u64>()));
        let (m,key)=fixture(&root,"one",&[("libraries/core.jar",b"GOOD")]);
        let initial=Release{manifest:m.clone(),installed:vec!["libraries/core.jar".into()],id:format!("{:032x}",901),preset:None,plan_sha256:None};
        commit(&root,initial,&key,&staged(&root,&m,&[("libraries/core.jar",b"GOOD")])).unwrap();
        fs::write(root.join("libraries/core.jar"),b"BAD").unwrap();
        let operation="repair-0246";
        let repaired_stage=base(&root).join("work").join(hex::encode(Sha256::digest(operation.as_bytes()))).join("files");
        fs::create_dir_all(repaired_stage.join("libraries")).unwrap();
        fs::write(repaired_stage.join("libraries/core.jar"),b"GOOD").unwrap();
        let (_,rx)=watch::channel(Directive::Running);
        let result=install(&m,&root,&key,None,operation.into(),rx,None).await.unwrap();
        assert_eq!(result.failed,0);
        assert_eq!(fs::read(root.join("libraries/core.jar")).unwrap(),b"GOOD");
        let active=pointer(&root).unwrap().active.unwrap();
        assert_eq!(active.plan_sha256,Some(resolved_download_0246::resolve(&m,None).unwrap().sha256));
        assert!(rollback(&root,&key).await.unwrap_err().contains("Отсутствует последняя подтверждённо исправная версия клиента"),
            "Восстановление начальной установки не должно считать повреждённые данные последней работоспособной версией");
        assert_eq!(fs::read(root.join("libraries/core.jar")).unwrap(),b"GOOD");
        fs::remove_dir_all(root).unwrap();
    }
    // Предыдущий исправный релиз должен оставаться доступным для восстановления даже после ремонта
    // текущего. Иначе восстановление B → B перезапишет контрольную точку A → B
    // потенциально повреждёнными байтами B.
    #[tokio::test]
    async fn repair_keeps_the_previous_verified_release_for_explicit_rollback_0409() {
        let root=std::env::temp_dir().join(format!("nl-lkg-repair-0409-{}-{:x}",std::process::id(),rand::random::<u64>()));
        let (a,key)=fixture(&root,"a",&[("mods/core.jar",b"OLD")]);
        let (b,_)=fixture(&root,"b",&[("mods/core.jar",b"NEW"),("mods/added.jar",b"ADDED")]);
        let first=Release{manifest:a.clone(),installed:vec!["mods/core.jar".into()],id:format!("{:032x}",401),preset:None,plan_sha256:None};
        commit(&root,first,&key,&staged(&root,&a,&[("mods/core.jar",b"OLD")])).unwrap();
        let second=Release{manifest:b.clone(),installed:vec!["mods/core.jar".into(),"mods/added.jar".into()],id:format!("{:032x}",402),preset:None,plan_sha256:None};
        commit(&root,second,&key,&staged(&root,&b,&[("mods/core.jar",b"NEW"),("mods/added.jar",b"ADDED")])).unwrap();
        let original_backup=last_known_good(&root).unwrap().unwrap().backup_id;
        fs::create_dir_all(root.join("saves/test-world")).unwrap();
        fs::write(root.join("saves/test-world/level.dat"),b"PLAYER_WORLD").unwrap();
        fs::write(root.join("mods/custom.jar"),b"PLAYER_MOD").unwrap();
        // Имитируем повреждение, ради которого игрок запросил восстановление.
        fs::write(root.join("mods/core.jar"),b"BAD").unwrap();
        let repaired=Release{manifest:b.clone(),installed:vec!["mods/core.jar".into(),"mods/added.jar".into()],id:format!("{:032x}",403),preset:None,plan_sha256:None};
        commit(&root,repaired,&key,&staged(&root,&b,&[("mods/core.jar",b"NEW"),("mods/added.jar",b"ADDED")])).unwrap();
        assert_eq!(fs::read(root.join("mods/core.jar")).unwrap(),b"NEW");
        let checkpoint=last_known_good(&root).unwrap().unwrap();
        assert_eq!(checkpoint.backup_id,original_backup,"восстановление должно сохранять резервную копию A");
        assert_eq!(checkpoint.next.id,format!("{:032x}",403));
        // Повторное восстановление тоже не должно терять исходную контрольную точку A.
        fs::write(root.join("mods/core.jar"),b"SECOND_BAD").unwrap();
        let second_repair=Release{manifest:b.clone(),installed:vec!["mods/core.jar".into(),"mods/added.jar".into()],id:format!("{:032x}",404),preset:None,plan_sha256:None};
        commit(&root,second_repair,&key,&staged(&root,&b,&[("mods/core.jar",b"NEW"),("mods/added.jar",b"ADDED")])).unwrap();
        let checkpoint=last_known_good(&root).unwrap().unwrap();
        assert_eq!(checkpoint.backup_id,original_backup);
        assert_eq!(checkpoint.next.id,format!("{:032x}",404));
        rollback(&root,&key).await.unwrap();
        assert_eq!(fs::read(root.join("mods/core.jar")).unwrap(),b"OLD");
        assert!(!root.join("mods/added.jar").exists());
        assert_eq!(fs::read(root.join("mods/custom.jar")).unwrap(),b"PLAYER_MOD");
        assert_eq!(fs::read(root.join("saves/test-world/level.dat")).unwrap(),b"PLAYER_WORLD");
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn crash_after_repair_pointer_recovers_the_earlier_rollback_checkpoint_0409() {
        let root=std::env::temp_dir().join(format!("nl-lkg-crash-0409-{}-{:x}",std::process::id(),rand::random::<u64>()));
        let (a,key)=fixture(&root,"a",&[("libraries/game.jar",b"A")]);
        let (b,_)=fixture(&root,"b",&[("libraries/game.jar",b"B")]);
        let release=|manifest:Manifest,id:u128|Release{manifest,installed:vec!["libraries/game.jar".into()],id:format!("{id:032x}"),preset:None,plan_sha256:None};
        commit(&root,release(a.clone(),411),&key,&staged(&root,&a,&[("libraries/game.jar",b"A")])).unwrap();
        commit(&root,release(b.clone(),412),&key,&staged(&root,&b,&[("libraries/game.jar",b"B")])).unwrap();
        let before_repair=last_known_good(&root).unwrap().unwrap();
        fs::write(root.join("libraries/game.jar"),b"DAMAGED").unwrap();
        commit(&root,release(b.clone(),413),&key,&staged(&root,&b,&[("libraries/game.jar",b"B")])).unwrap();
        // Внедрение сбоя: фиксация опубликовала указатель исправленной версии, но питание
        // исчезло до устойчивого сохранения новой контрольной точки и полного переключения.
        for slot in 0..2 { let _=fs::remove_file(state_path(&root,"last-known-good",slot)); }
        write_slot(&root,"last-known-good",before_repair.generation,&before_repair).unwrap();
        let mut pending=journal(&root).unwrap().unwrap();
        pending.state="switching".into();
        pending.generation+=1;
        write_slot(&root,"switch",pending.generation,&pending).unwrap();
        recover(&root,&key).await.unwrap();
        assert_eq!(last_known_good(&root).unwrap().unwrap().next.id,format!("{:032x}",413));
        rollback(&root,&key).await.unwrap();
        assert_eq!(fs::read(root.join("libraries/game.jar")).unwrap(),b"A");
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn initial_install_has_no_previous_release_to_roll_back_to_0409() {
        let root=std::env::temp_dir().join(format!("nl-no-prior-0409-{}-{:x}",std::process::id(),rand::random::<u64>()));
        let (m,key)=fixture(&root,"first",&[("libraries/client.jar",b"READY")]);
        let r=Release{manifest:m.clone(),installed:vec!["libraries/client.jar".into()],id:format!("{:032x}",419),preset:None,plan_sha256:None};
        commit(&root,r,&key,&staged(&root,&m,&[("libraries/client.jar",b"READY")])).unwrap();
        assert!(rollback(&root,&key).await.is_err());
        assert_eq!(fs::read(root.join("libraries/client.jar")).unwrap(),b"READY");
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn ownership_conflict_blocks_before_any_network_request_0246(){
        let root=std::env::temp_dir().join(format!("nl-preflight-0246-{}-{:x}",std::process::id(),rand::random::<u64>()));
        let (m,key)=fixture(&root,"one",&[("mods/unowned.jar",b"SIGNED")]);
        fs::create_dir_all(root.join("mods")).unwrap();
        fs::write(root.join("mods/unowned.jar"),b"SIGNED").unwrap();
        let (_,rx)=watch::channel(Directive::Running);
        let error=install(&m,&root,&key,None,"fail-0246".into(),rx,None).await.unwrap_err();
        assert!(error.contains("Незарегистрированный пользовательский файл"),"{error}");
        assert_eq!(fs::read(root.join("mods/unowned.jar")).unwrap(),b"SIGNED");
        assert!(pointer(&root).unwrap().active.is_none());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn identical_untracked_file_must_not_be_claimed_as_managed_0246(){
        let root=std::env::temp_dir().join(format!("nl-unowned-0246-{}-{:x}",std::process::id(),rand::random::<u64>()));
        let (m,key)=fixture(&root,"1",&[("mods/player.jar",b"MATCH")]);
        fs::create_dir_all(root.join("mods")).unwrap();
        fs::write(root.join("mods/player.jar"),b"MATCH").unwrap();
        let next=Release{manifest:m.clone(),installed:vec!["mods/player.jar".into()],id:format!("{:032x}",94),preset:None,plan_sha256:None};
        let stage=staged(&root,&m,&[("mods/player.jar",b"MATCH")]);
        assert!(commit(&root,next,&key,&stage).unwrap_err().contains("Незарегистрированный пользовательский файл"));
        assert_eq!(fs::read(root.join("mods/player.jar")).unwrap(),b"MATCH");
        assert!(pointer(&root).unwrap().active.is_none());
        fs::remove_dir_all(root).unwrap();
    }
    #[tokio::test]
    async fn switch_only_registered_paths_and_explicit_rollback_preserve_user_data() {
        let root = std::env::temp_dir().join(format!("nl-txn-{}-{:x}",std::process::id(),rand::random::<u64>()));
        let (m1,key) = fixture(&root,"1",&[("mods/a.jar",b"OLD"),("mods/retired.jar",b"RETIRED")]);
        let one = Release { manifest:m1.clone(), installed:m1.files.iter().map(|f|f.path.clone()).collect(), id:format!("{:032x}",1),preset:None,plan_sha256:None };
        commit(&root,one,&key,&staged(&root,&m1,&[("mods/a.jar",b"OLD"),("mods/retired.jar",b"RETIRED")])).unwrap();
        fs::create_dir_all(root.join("saves/world")).unwrap();
        fs::write(root.join("saves/world/level.dat"),b"WORLD").unwrap();
        fs::write(root.join("mods/custom.jar"),b"PLAYER").unwrap();
        let (m2,_) = fixture(&root,"2",&[("mods/a.jar",b"NEW"),("mods/b.jar",b"ADDED")]);
        let next = Release { manifest:m2.clone(), installed:m2.files.iter().map(|f|f.path.clone()).collect(), id:format!("{:032x}",2),preset:None,plan_sha256:None };
        commit(&root,next,&key,&staged(&root,&m2,&[("mods/a.jar",b"NEW"),("mods/b.jar",b"ADDED")])).unwrap();
        assert_eq!(fs::read(root.join("mods/a.jar")).unwrap(),b"NEW");
        assert!(!root.join("mods/retired.jar").exists());
        assert_eq!(fs::read(root.join("mods/custom.jar")).unwrap(),b"PLAYER");
        rollback(&root,&key).await.unwrap();
        assert_eq!(fs::read(root.join("mods/a.jar")).unwrap(),b"OLD");
        assert_eq!(fs::read(root.join("mods/retired.jar")).unwrap(),b"RETIRED");
        assert!(!root.join("mods/b.jar").exists());
        assert_eq!(fs::read(root.join("saves/world/level.dat")).unwrap(),b"WORLD");
        let _ = fs::remove_dir_all(root);
    }
    #[test]
    fn interrupted_switch_restores_old_set_including_removed_paths() {
        let root = std::env::temp_dir().join(format!("nl-txn-crash-{}-{:x}",std::process::id(),rand::random::<u64>()));
        let (m,key) = fixture(&root,"1",&[("libraries/a.jar",b"OLD")]);
        let first = Release { manifest:m.clone(), installed:vec!["libraries/a.jar".into()], id:format!("{:032x}",1),preset:None,plan_sha256:None };
        commit(&root,first,&key,&staged(&root,&m,&[("libraries/a.jar",b"OLD")])).unwrap();
        let (m2,_) = fixture(&root,"2",&[("libraries/a.jar",b"NEW")]);
        let next = Release { manifest:m2, installed:vec!["libraries/a.jar".into()], id:format!("{:032x}",2),preset:None,plan_sha256:None };
        let old = pointer(&root).unwrap().active;
        let back_id = format!("{:032x}",3);
        let back = backup_dir(&root,&back_id);
        fs::create_dir_all(back.join("libraries")).unwrap();
        copy_durable(&root.join("libraries/a.jar"),&back.join("libraries/a.jar")).unwrap();
        let generation = journal(&root).unwrap().unwrap().generation + 1;
        let switching = Journal { schema:SCHEMA, generation, state:"switching".into(), previous:old, next, backup_id:back_id,
            entries:vec![Backup{path:"libraries/a.jar".into(),old_sha256:Some(hex::encode(Sha256::digest(b"OLD"))),
                new_sha256:Some(hex::encode(Sha256::digest(b"NEW")))}] };
        write_slot(&root,"switch",generation,&switching).unwrap();
        fs::write(root.join("libraries/a.jar"),b"NEW").unwrap();
        recover_locked(&root,&key).unwrap();
        assert_eq!(fs::read(root.join("libraries/a.jar")).unwrap(),b"OLD");
        assert_eq!(pointer(&root).unwrap().active.unwrap().manifest.version,"1");
        let _ = fs::remove_dir_all(root);
    }
    #[test]
    fn failed_precommit_verification_does_not_touch_live_files() {
        let root = std::env::temp_dir().join(format!("nl-txn-bad-stage-{}-{:x}",std::process::id(),rand::random::<u64>()));
        let (m,key) = fixture(&root,"1",&[("libraries/a.jar",b"SIGNED")]);
        fs::create_dir_all(root.join("libraries")).unwrap();
        fs::write(root.join("libraries/a.jar"),b"ORIGINAL").unwrap();
        fs::write(root.join("options.txt"),b"PLAYER").unwrap();
        let next = Release { manifest:m.clone(), installed:vec!["libraries/a.jar".into()], id:format!("{:032x}",4),preset:None,plan_sha256:None };
        let broken = staged(&root,&m,&[("libraries/a.jar",b"INJECTED")]);
        assert!(commit(&root,next,&key,&broken).is_err());
        assert_eq!(fs::read(root.join("libraries/a.jar")).unwrap(),b"ORIGINAL");
        assert_eq!(fs::read(root.join("options.txt")).unwrap(),b"PLAYER");
        assert!(pointer(&root).unwrap().active.is_none());
        let _ = fs::remove_dir_all(root);
    }
    #[test]
    fn rollback_interrupted_after_partial_restore_resumes_reverting() {
        let root = std::env::temp_dir().join(format!("nl-txn-reverting-{}-{:x}",std::process::id(),rand::random::<u64>()));
        let (m,key) = fixture(&root,"1",&[("mods/a.jar",b"OLD")]);
        let old = Release { manifest:m.clone(), installed:vec!["mods/a.jar".into()], id:format!("{:032x}",5),preset:None,plan_sha256:None };
        commit(&root,old,&key,&staged(&root,&m,&[("mods/a.jar",b"OLD")])).unwrap();
        let (m2,_) = fixture(&root,"2",&[("mods/a.jar",b"NEW")]);
        let new = Release { manifest:m2.clone(), installed:vec!["mods/a.jar".into()], id:format!("{:032x}",6),preset:None,plan_sha256:None };
        commit(&root,new,&key,&staged(&root,&m2,&[("mods/a.jar",b"NEW")])).unwrap();
        let mut entry = journal(&root).unwrap().unwrap();
        entry.state = "reverting".into(); entry.generation += 1;
        write_slot(&root,"switch",entry.generation,&entry).unwrap();
        // Имитируем сбой до восстановления любых старых байтов.
        recover_locked(&root,&key).unwrap();
        assert_eq!(fs::read(root.join("mods/a.jar")).unwrap(),b"OLD");
        assert_eq!(pointer(&root).unwrap().active.unwrap().manifest.version,"1");
        let _ = fs::remove_dir_all(root);
    }
    #[test]
    fn backup_corruption_blocks_destructive_recovery() {
        let root = std::env::temp_dir().join(format!("nl-txn-corrupt-{}-{:x}",std::process::id(),rand::random::<u64>()));
        let (m,key) = fixture(&root,"1",&[("mods/a.jar",b"OLD")]);
        let old = Release { manifest:m.clone(), installed:vec!["mods/a.jar".into()], id:format!("{:032x}",7),preset:None,plan_sha256:None };
        commit(&root,old,&key,&staged(&root,&m,&[("mods/a.jar",b"OLD")])).unwrap();
        let (m2,_) = fixture(&root,"2",&[("mods/a.jar",b"NEW")]);
        let new = Release { manifest:m2.clone(), installed:vec!["mods/a.jar".into()], id:format!("{:032x}",8),preset:None,plan_sha256:None };
        commit(&root,new,&key,&staged(&root,&m2,&[("mods/a.jar",b"NEW")])).unwrap();
        let mut entry = journal(&root).unwrap().unwrap();
        fs::write(backup_dir(&root,&entry.backup_id).join("mods/a.jar"),b"TAMPERED").unwrap();
        entry.state = "reverting".into(); entry.generation += 1;
        write_slot(&root,"switch",entry.generation,&entry).unwrap();
        assert!(recover_locked(&root,&key).is_err());
        assert_eq!(fs::read(root.join("mods/a.jar")).unwrap(),b"NEW");
        assert_eq!(journal(&root).unwrap().unwrap().state,"reverting");
        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn live_launch_lease_prevents_switching_files_while_game_is_running() {
        let root = std::env::temp_dir().join(format!("nl-txn-lease-{}-{:x}",std::process::id(),rand::random::<u64>()));
        let (m1,key) = fixture(&root,"1",&[("libraries/a.jar",b"OLD")]);
        let old = Release { manifest:m1.clone(), installed:vec!["libraries/a.jar".into()], id:format!("{:032x}",9),preset:None,plan_sha256:None };
        commit(&root,old,&key,&staged(&root,&m1,&[("libraries/a.jar",b"OLD")])).unwrap();
        let lease = acquire_launch_lease(&m1,&root,&key).await.unwrap();
        let (m2,_) = fixture(&root,"2",&[("libraries/a.jar",b"NEW")]);
        let new = Release { manifest:m2.clone(), installed:vec!["libraries/a.jar".into()], id:format!("{:032x}",10),preset:None,plan_sha256:None };
        let target = staged(&root,&m2,&[("libraries/a.jar",b"NEW")]);
        assert!(commit(&root,new.clone(),&key,&target).is_err());
        assert_eq!(fs::read(root.join("libraries/a.jar")).unwrap(),b"OLD");
        drop(lease);
        commit(&root,new,&key,&target).unwrap();
        assert_eq!(fs::read(root.join("libraries/a.jar")).unwrap(),b"NEW");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn untracked_custom_mod_is_not_overwritten_by_new_managed_path() {
        let root = std::env::temp_dir().join(format!("nl-user-conflict-{}-{:x}",std::process::id(),rand::random::<u64>()));
        let (manifest,key) = fixture(&root,"new",&[("mods/custom.jar",b"PUBLISHED")]);
        fs::create_dir_all(root.join("mods")).unwrap();
        fs::write(root.join("mods/custom.jar"),b"CUSTOM_PLAYER_DATA").unwrap();
        let next = Release { manifest: manifest.clone(), installed:vec!["mods/custom.jar".into()], id:format!("{:032x}",60),preset:None,plan_sha256:None };
        let work = staged(&root,&manifest,&[("mods/custom.jar",b"PUBLISHED")]);
        let error = commit(&root,next,&key,&work).unwrap_err();
        assert!(error.contains("Незарегистрированный пользовательский файл"), "{error}");
        assert_eq!(fs::read(root.join("mods/custom.jar")).unwrap(),b"CUSTOM_PLAYER_DATA");
        assert!(pointer(&root).unwrap().active.is_none());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn readonly_existing_file_rejects_switch_without_journal_mutation() {
        let root = std::env::temp_dir().join(format!("nl-readonly-{}-{:x}",std::process::id(),rand::random::<u64>()));
        let (manifest,key) = fixture(&root,"base",&[("libraries/core.jar",b"OLD")]);
        let old = Release { manifest:manifest.clone(), installed:vec!["libraries/core.jar".into()], id:format!("{:032x}",61),preset:None,plan_sha256:None };
        commit(&root,old,&key,&staged(&root,&manifest,&[("libraries/core.jar",b"OLD")])).unwrap();
        let (new_manifest,_) = fixture(&root,"new",&[("libraries/core.jar",b"NEXT")]);
        let next = Release { manifest:new_manifest.clone(), installed:vec!["libraries/core.jar".into()], id:format!("{:032x}",62),preset:None,plan_sha256:None };
        let dest = root.join("libraries/core.jar");
        let original_permissions = fs::metadata(&dest).unwrap().permissions();
        let mut permissions = original_permissions.clone();
        permissions.set_readonly(true);
        fs::set_permissions(&dest, permissions).unwrap();
        let before = journal(&root).unwrap().unwrap().generation;
        assert!(commit(&root,next,&key,&staged(&root,&new_manifest,&[("libraries/core.jar",b"NEXT")])).is_err());
        assert_eq!(journal(&root).unwrap().unwrap().generation, before);
        assert_eq!(fs::read(&dest).unwrap(),b"OLD");
        assert_eq!(pointer(&root).unwrap().active.unwrap().manifest.version,"base");
        fs::set_permissions(&dest, original_permissions).unwrap();
        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn insufficient_disk_budget_fails_before_live_mutation() {
        let root = std::env::temp_dir().join(format!("nl-capacity-{}-{:x}",std::process::id(),rand::random::<u64>()));
        let (old_manifest,key) = fixture(&root,"base",&[("libraries/a.jar",b"OLD")]);
        let old = Release { manifest:old_manifest.clone(), installed:vec!["libraries/a.jar".into()], id:format!("{:032x}",65),preset:None,plan_sha256:None };
        commit(&root,old,&key,&staged(&root,&old_manifest,&[("libraries/a.jar",b"OLD")])).unwrap();
        let old_generation = pointer(&root).unwrap().generation;
        let mut oversized = old_manifest.clone();
        oversized.version = "oversized".into();
        oversized.files[0].size = u64::MAX / 8;
        sign_manifest(&mut oversized, &"1a".repeat(32), "2026-10-19T00:00:00Z").unwrap();
        let (_tx,control) = watch::channel(Directive::Running);
        let err = install(&oversized,&root,&key,None,format!("budget-{:x}",rand::random::<u64>()),control,None).await.unwrap_err();
        assert!(err.contains("Недостаточно свободного места") || err.contains("Переполнение"), "{err}");
        assert_eq!(pointer(&root).unwrap().generation,old_generation);
        assert_eq!(fs::read(root.join("libraries/a.jar")).unwrap(),b"OLD");
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_target_prevents_install_without_modifying_external_file() {
        use std::os::unix::fs::symlink;
        let root = std::env::temp_dir().join(format!("nl-symlink-{}-{:x}",std::process::id(),rand::random::<u64>()));
        let external = std::env::temp_dir().join(format!("nl-symlink-external-{}-{:x}",std::process::id(),rand::random::<u64>()));
        fs::create_dir_all(root.join("mods")).unwrap();
        fs::write(&external,b"USER_SECRET").unwrap();
        symlink(&external,root.join("mods/core.jar")).unwrap();
        let (manifest,key) = fixture(&root,"new",&[("mods/core.jar",b"SIGNED")]);
        let next = Release { manifest:manifest.clone(), installed:vec!["mods/core.jar".into()], id:format!("{:032x}",63),preset:None,plan_sha256:None };
        assert!(commit(&root,next,&key,&staged(&root,&manifest,&[("mods/core.jar",b"SIGNED")])).is_err());
        assert_eq!(fs::read(&external).unwrap(),b"USER_SECRET");
        assert!(fs::symlink_metadata(root.join("mods/core.jar")).unwrap().file_type().is_symlink());
        let _ = fs::remove_dir_all(root); let _ = fs::remove_file(external);
    }

    #[test]
    fn crash_after_first_file_of_two_recovers_complete_old_release() {
        let root = std::env::temp_dir().join(format!("nl-multi-crash-{}-{:x}",std::process::id(),rand::random::<u64>()));
        let (old_m,key) = fixture(&root,"old",&[("mods/a.jar",b"OLD_A"),("mods/b.jar",b"OLD_B")]);
        let old = Release { manifest:old_m.clone(), installed:vec!["mods/a.jar".into(),"mods/b.jar".into()], id:format!("{:032x}",71),preset:None,plan_sha256:None };
        commit(&root,old,&key,&staged(&root,&old_m,&[("mods/a.jar",b"OLD_A"),("mods/b.jar",b"OLD_B")])).unwrap();
        let (new_m,_) = fixture(&root,"new",&[("mods/a.jar",b"NEW_A"),("mods/b.jar",b"NEW_B")]);
        let next = Release { manifest:new_m.clone(), installed:vec!["mods/a.jar".into(),"mods/b.jar".into()], id:format!("{:032x}",72),preset:None,plan_sha256:None };
        let backup_id = format!("{:032x}",73);
        let back = backup_dir(&root,&backup_id);
        fs::create_dir_all(back.join("mods")).unwrap();
        let entries = ["mods/a.jar", "mods/b.jar"].iter().map(|p| {
            copy_durable(&root.join(p), &back.join(p)).unwrap();
            Backup { path: (*p).into(), old_sha256:Some(hash(&root.join(p)).unwrap()),
                new_sha256:Some(new_m.files.iter().find(|f|f.path == *p).unwrap().sha256.clone()) }
        }).collect();
        let generation = journal(&root).unwrap().unwrap().generation + 1;
        let j = Journal { schema:SCHEMA, generation, state:"switching".into(), previous:pointer(&root).unwrap().active,
            next, backup_id, entries };
        write_slot(&root,"switch",generation,&j).unwrap();
        fs::write(root.join("mods/a.jar"),b"NEW_A").unwrap();
        // После перезапуска необходимо блокировать запуск смешанного набора и воспроизвести журнал.
        recover_locked(&root,&key).unwrap();
        assert_eq!(fs::read(root.join("mods/a.jar")).unwrap(),b"OLD_A");
        assert_eq!(fs::read(root.join("mods/b.jar")).unwrap(),b"OLD_B");
        assert_eq!(pointer(&root).unwrap().active.unwrap().manifest.version,"old");
        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn real_http_download_is_staged_verified_then_published_by_installer() {
        use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpListener};
        let root = std::env::temp_dir().join(format!("nl-txn-http-{}-{:x}",std::process::id(),rand::random::<u64>()));
        let payload = format!("REAL_VERIFIED_BYTES_0235_{:016x}", rand::random::<u64>()).into_bytes();
        let serving = payload.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/resource",listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8;4096];
            let _ = conn.read(&mut buf).await.unwrap();
            let response = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"release-one\"\r\nConnection: close\r\n\r\n", serving.len());
            conn.write_all(response.as_bytes()).await.unwrap();
            conn.write_all(&serving).await.unwrap();
            let _ = conn.shutdown().await;
        });
        let (mut manifest,key) = fixture(&root,"http",&[("libraries/downloaded.jar",payload.as_slice())]);
        manifest.files[0].url = url;
        sign_manifest(&mut manifest, &"1a".repeat(32), "2026-10-19T00:00:00Z").unwrap();
        let (_tx,control) = watch::channel(Directive::Running);
        let result = install(&manifest,&root,&key,None,format!("http-test-{:x}",rand::random::<u64>()),control,None).await.unwrap();
        assert_eq!(result.failed,0);
        assert_eq!(fs::read(root.join("libraries/downloaded.jar")).unwrap(),payload);
        assert_eq!(pointer(&root).unwrap().active.unwrap().manifest.version,"http");
        server.await.unwrap();
        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn signed_game_rollback_must_use_new_authorized_generation_02311() {
        let root = std::env::temp_dir().join(format!("nl-game-gen-{}-{:x}",std::process::id(),rand::random::<u64>()));
        let (mut one,key)=fixture(&root,"old",&[("mods/main.jar",b"OLD")]);
        one.game_release_generation=10;
        sign_manifest(&mut one,&"1a".repeat(32),"2026-10-19T00:00:00Z").unwrap();
        let original_digest=hex::encode(Sha256::digest(serde_json::to_vec(&one).unwrap()));
        let first=Release{manifest:one.clone(),installed:vec!["mods/main.jar".into()],id:format!("{:032x}",100),preset:None,plan_sha256:None };
        commit(&root,first,&key,&staged(&root,&one,&[("mods/main.jar",b"OLD")])).unwrap();
        let (mut two,_)=fixture(&root,"new",&[("mods/main.jar",b"NEW")]);
        two.game_release_generation=11;
        sign_manifest(&mut two,&"1a".repeat(32),"2026-10-19T00:00:00Z").unwrap();
        let second=Release{manifest:two.clone(),installed:vec!["mods/main.jar".into()],id:format!("{:032x}",101),preset:None,plan_sha256:None };
        commit(&root,second,&key,&staged(&root,&two,&[("mods/main.jar",b"NEW")])).unwrap();
        assert!(rollback(&root,&key).await.is_err(),"Локальный откат без подписи не должен позволять переход на более старый защищённый релиз");
        assert_eq!(fs::read(root.join("mods/main.jar")).unwrap(),b"NEW");
        let previous=Release{manifest:one.clone(),installed:vec!["mods/main.jar".into()],id:format!("{:032x}",102),preset:None,plan_sha256:None };
        assert!(commit(&root,previous,&key,&staged(&root,&one,&[("mods/main.jar",b"OLD")])).is_err());
        let (mut authorized,_)=fixture(&root,"old-content-authorized-again",&[("mods/main.jar",b"OLD")]);
        authorized.game_release_generation=12;
        authorized.rollback_source=Some(crate::GameRollbackSource02311{
            version:"old".into(),manifest_sha256:original_digest,game_release_generation:10,
        });
        sign_manifest(&mut authorized,&"1a".repeat(32),"2026-10-19T00:00:00Z").unwrap();
        let approved=Release{manifest:authorized.clone(),installed:vec!["mods/main.jar".into()],id:format!("{:032x}",103),preset:None,plan_sha256:None };
        commit(&root,approved,&key,&staged(&root,&authorized,&[("mods/main.jar",b"OLD")])).unwrap();
        assert_eq!(fs::read(root.join("mods/main.jar")).unwrap(),b"OLD");
        assert!(crate::release_generations::check(&root,&two).is_err());
        fs::remove_dir_all(root).unwrap();
    }

}

/// Прочитать ПРОВЕРЕННУЮ запись владения установленными файлами для сравнения компонентов Desktop.
/// Никогда не определять владение сканированием диска и не читать неподписанный список клиента.
pub fn installed_component_state_0247(manifest:&Manifest,root:&Path,key:&str)->Result<(Option<String>,Vec<String>),String>{
    verify_manifest_signature(manifest,key)?;
    if journal(root)?.is_some_and(|j|j.state!="complete"){
        return Err("Транзакция релиза не завершена: восстановите её перед изменением компонентов".into());
    }
    let Some(active)=pointer(root)?.active else {return Ok((None,Vec::new()))};
    validate_release(&active,key)?;
    if active.manifest.signature.as_ref().map(|v|(&v.public_key,&v.signature))!=
       manifest.signature.as_ref().map(|v|(&v.public_key,&v.signature)) {
        // Другой выпуск: пути по-прежнему принадлежат ПРОВЕРЕННОМУ старому выпуску.
        return Ok((active.preset,active.installed));
    }
    Ok((active.preset,active.installed))
}

/// Проверяйте предложенный путь управляемого файла, не принимая владение им. Коллизии установленных
/// файлов обрабатываются транзакционной подготовкой, но UI не должен показывать вводящий в
/// заблуждение «нулевой объём загрузки» поверх пользовательских файлов.
pub fn check_unowned_path_0247(root:&Path,relative:&str)->Result<(),String>{
    let destination=safe_join(root,relative)?;
    file_ownership::ensure_no_symlinks(root,&destination)?;
    if destination.exists(){return Err(format!("Конфликт с пользовательским файлом: {relative}"))}
    Ok(())
}

// 0.35.9: пользовательские файлы никогда не входили в подписанное управляемое владение. До
// закрепления их путей новым выпуском игрок может явным действием переместить их в долговечный
// обнаруживаемый архив. Это не ослабляет проверки перед фиксацией.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlayerConflict0359 {
    pub path: String,
    pub size: u64,
    pub sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlayerConflictResult0359 {
    pub files: Vec<PlayerConflict0359>,
    pub archive_directory: Option<String>,
}

fn find_player_conflicts_0359(root:&Path,manifest:&Manifest,key:&str,preset:Option<&str>)->Result<Vec<PlayerConflict0359>,String>{
    verify_manifest_signature(manifest,key)?;
    file_ownership::validate_download_targets(manifest)?;
    let plan=resolved_download_0246::resolve(manifest,preset)?;
    let active=pointer(root)?.active;
    if let Some(ref old)=active{validate_release(old,key)?;}
    let mut files=Vec::new();
    let mut bytes=0_u64;
    for f in &plan.files {
        if active.as_ref().is_some_and(|old|old.installed.contains(&f.path)){continue;}
        let live=safe_join(root,&f.path)?;
        file_ownership::ensure_no_symlinks(root,&live)?;
        match fs::symlink_metadata(&live){
            Ok(meta)=>{
                if !meta.is_file() || meta.file_type().is_symlink(){return Err(format!("Конфликт с пользовательским файлом: {}",f.path))}
                if files.len()>=4096 {return Err("Слишком много конфликтующих пользовательских файлов".into());}
                bytes=bytes.checked_add(meta.len()).ok_or("Переполнение размера архива конфликтов")?;
                if bytes>20*1024*1024*1024 {return Err("Архив конфликтующих файлов превышает 20 ГиБ; используйте ручной экспорт".into());}
                files.push(PlayerConflict0359{path:f.path.clone(),size:meta.len(),sha256:hash(&live)?});
            },
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>(),
            Err(e)=>return Err(format!("Не удалось проверить пользовательский файл {}: {e}",f.path)),
        }
    }
    Ok(files)
}

pub fn preview_player_conflicts_0359(manifest:&Manifest,root:&Path,key:&str,preset:Option<&str>)->Result<PlayerConflictResult0359,String>{
    let _guard=lock(root)?;
    let root=root.canonicalize().map_err(|e|e.to_string())?;
    recover_locked(&root,key)?;
    Ok(PlayerConflictResult0359{files:find_player_conflicts_0359(&root,manifest,key,preset)?,archive_directory:None})
}

// Вызывающая сторона обязана подтвердить точный предварительно показанный набор путей и хешей. Надёжный индекс
// записывается до первого переименования, чтобы прерванное сохранение оставалось обнаружимым. Переименования
// выполняются в пределах одной файловой системы и никогда не перезаписывают архивы.
pub fn preserve_player_conflicts_0359(manifest:&Manifest,root:&Path,key:&str,preset:Option<&str>,expected:&[PlayerConflict0359])->Result<PlayerConflictResult0359,String>{
    let _guard=lock(root)?;
    let root=root.canonicalize().map_err(|e|e.to_string())?;
    recover_locked(&root,key)?;
    let files=find_player_conflicts_0359(&root,manifest,key,preset)?;
    if files.len()!=expected.len()||files.iter().zip(expected).any(|(a,b)|a.path!=b.path||a.sha256!=b.sha256||a.size!=b.size){
        return Err("После предварительного просмотра пользовательские файлы изменились; обновите список конфликтов перед сохранением".into());
    }
    if files.is_empty(){return Ok(PlayerConflictResult0359{files,archive_directory:None})}
    let archive=base(&root).join("player-conflicts").join(format!("{:032x}",rand::random::<u128>()));
    safe_dir(&root,&archive)?;
    // Сохраните полный неизменяемый список перед переносом любых пользовательских байтов.
    let index=serde_json::to_vec_pretty(&serde_json::json!({
        "schemaVersion":"1.0","projectId":&manifest.project_id,"profileId":&manifest.profile_id,
        "channel":&manifest.channel,"release":&manifest.version,"files":&files
    })).map_err(|e|e.to_string())?;
    if index.len()>1024*1024{return Err("Индекс конфликтов пользовательских файлов превышает допустимый размер".into());}
    let index_path=archive.join("index.json");
    let mut file=fs::OpenOptions::new().write(true).create_new(true).open(&index_path).map_err(|e|e.to_string())?;
    file.write_all(&index).and_then(|_|file.sync_all()).map_err(|e|e.to_string())?;
    drop(file);
    sync_dir(&archive)?;
    let targets:Vec<_>=files.iter().map(|f|safe_join(&root,&f.path)).collect::<Result<_,_>>()?;
    platform_fs::preflight_targets(&root,&targets)?;
    for conflict in &files {
        let source=safe_join(&root,&conflict.path)?;
        let dest=safe_join(&archive,&conflict.path)?;
        file_ownership::ensure_no_symlinks(&root,&source)?;
        file_ownership::ensure_no_symlinks(&root,&dest)?;
        if !matches_digest(&source,&conflict.sha256,conflict.size){
            return Err(format!("Пользовательский файл изменился при сохранении конфликтов: {}; ранее сохранённые файлы находятся в {}",conflict.path,archive.display()));
        }
        safe_dir(&root,dest.parent().ok_or("Недопустимый путь архива конфликтов")?)?;
        if fs::symlink_metadata(&dest).is_ok(){return Err("Каталог назначения архива игрока уже существует".into())}
        fs::rename(&source,&dest).map_err(|e|format!("Не удалось сохранить пользовательский файл {}: {e}; ранее перемещённые файлы находятся в {}",conflict.path,archive.display()))?;
        if !matches_digest(&dest,&conflict.sha256,conflict.size){
            return Err(format!("Архивируемый файл игрока изменился во время сохранения: {}; архив оставлен в {}",conflict.path,archive.display()));
        }
        if let Some(parent)=source.parent(){sync_dir(parent)?;}
        if let Some(parent)=dest.parent(){sync_dir(parent)?;}
    }
    Ok(PlayerConflictResult0359{files,archive_directory:Some(archive.to_string_lossy().into_owned())})
}

/// Внешний Option отличает отсутствие совпадающего активного выпуска от
/// стандартного выбора установленного выпуска (внутренний None).
pub fn matching_installed_preset_0247(manifest:&Manifest,root:&Path,key:&str)->Result<Option<Option<String>>,String>{
    verify_manifest_signature(manifest,key)?;
    let Some(active)=pointer(root)?.active else {return Ok(None)};
    validate_release(&active,key)?;
    let same=active.manifest.signature.as_ref().map(|s|(&s.signature,&s.public_key))==
        manifest.signature.as_ref().map(|s|(&s.signature,&s.public_key));
    Ok(if same{Some(active.preset)}else{None})
}

/// Возвращайте только проверенный целый активный выпуск. Используется миграцией, экспортом и
/// синхронизацией UI отката. Сохранённые предпочтения Desktop не определяют установленный
/// выбор, а указатель выпуска без подписи недостоверен.
pub fn verified_active_selection_02410(root:&Path,key:&str)->Result<Option<(Manifest,Option<String>)>,String>{
    let _guard=lock(root)?;
    let root=root.canonicalize().map_err(|e|e.to_string())?;
    recover_locked(&root,key)?;
    let Some(active)=pointer(&root)?.active else{return Ok(None)};
    validate_release(&active,key)?;
    if !verify_installed(&root,&active)? {return Err("В активном релизе есть повреждённые файлы; восстановите их перед экспортом или миграцией".into())}
    Ok(Some((active.manifest,active.preset)))
}
