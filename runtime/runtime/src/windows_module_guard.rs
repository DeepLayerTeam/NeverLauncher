use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};

pub const GUARD_MODULE_GUARD_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WindowsModuleGuardReport {
    pub version: u32,
    pub active: bool,
    pub healthy: bool,
    pub baseline_module_count: u32,
    pub current_module_count: u32,
    pub event_count: u64,
    pub load_events: u64,
    pub unload_events: u64,
    pub heartbeat_count: u64,
    pub last_sequence: u64,
    pub dropped_event_count: u64,
    pub violation_count: u32,
    pub event_chain_sha256: String,
    pub module_set_sha256: String,
    pub last_heartbeat_unix_ms: u64,
    pub hook_engine: crate::WindowsHookEngineReport,
    pub memory_integrity: crate::WindowsMemoryIntegrityReport,
    #[serde(default)]
    pub thread_process_integrity: crate::WindowsThreadProcessIntegrityReport,
    #[serde(default)]
    pub debug_instrumentation: crate::WindowsDebugInstrumentationReport,
    #[serde(default)]
    pub jvm_aware: crate::WindowsJvmAwareProtectionReport,
    #[serde(default)]
    pub continuous_guard: crate::WindowsContinuousGuardReport,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_violation: String,
}

impl Default for WindowsModuleGuardReport {
    fn default() -> Self {
        Self {
            version: GUARD_MODULE_GUARD_VERSION,
            active: false,
            healthy: false,
            baseline_module_count: 0,
            current_module_count: 0,
            event_count: 0,
            load_events: 0,
            unload_events: 0,
            heartbeat_count: 0,
            last_sequence: 0,
            dropped_event_count: 0,
            violation_count: 0,
            event_chain_sha256: String::new(),
            module_set_sha256: String::new(),
            last_heartbeat_unix_ms: 0,
            hook_engine: crate::WindowsHookEngineReport::default(),
            memory_integrity: crate::WindowsMemoryIntegrityReport::default(),
            thread_process_integrity: crate::WindowsThreadProcessIntegrityReport::default(),
            debug_instrumentation: crate::WindowsDebugInstrumentationReport::default(),
            jvm_aware: crate::WindowsJvmAwareProtectionReport::default(),
            continuous_guard: crate::WindowsContinuousGuardReport::default(),
            last_violation: String::new(),
        }
    }
}

#[derive(Clone)]
pub struct WindowsModuleGuardSession {
    state: Arc<Mutex<WindowsModuleGuardReport>>,
}

impl std::fmt::Debug for WindowsModuleGuardSession {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WindowsModuleGuardSession")
            .field("report", &self.report())
            .finish()
    }
}

impl WindowsModuleGuardSession {
    pub fn report(&self) -> WindowsModuleGuardReport {
        match self.state.lock() {
            Ok(report) => report.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use crate::verify_windows_authenticode_trust;
    use hmac::{Hmac, Mac};
    use sha2::{Digest, Sha256};
    use std::{
        collections::HashMap,
        ffi::OsString,
        fs::File,
        io::{BufReader, Read},
        mem::size_of,
        os::windows::ffi::OsStringExt,
        path::{Path, PathBuf},
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };
    use subtle::ConstantTimeEq;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::windows::named_pipe::NamedPipeServer,
        process::Command,
        time::timeout,
    };
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE},
        System::{
            Diagnostics::ToolHelp::{
                CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, MODULEENTRY32W,
                TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32,
            },
            Threading::{
                GetExitCodeProcess, OpenProcess, TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION,
                PROCESS_TERMINATE,
            },
        },
    };
    use zeroize::Zeroize;

    // Считывайте порт отладки у процесса Guard, а не у потенциально
    // приостановленного JVM Sensor. Отладчик может остановить все JVM-потоки
    // до отправки сообщения о вмешательстве. Тогда тайм-аут потока должен
    // всё равно распознать отладчик и отнести нарушение к Debug Guard.
    #[link(name = "kernel32")]
    extern "system" {
        fn CheckRemoteDebuggerPresent(process: HANDLE, debugger_present: *mut i32) -> i32;
    }

    type HmacSha256 = Hmac<Sha256>;

    const SENSOR_PROTOCOL_VERSION: u32 = 3;
    const MODULE_GUARD_ARM_MAGIC: &[u8; 8] = b"NGARM004";
    const MODULE_GUARD_ARM_DOMAIN: &[u8] = b"guard-module-guard-arm-v2";
    const MODULE_EVENT_MAGIC: &[u8; 8] = b"NGMOD004";
    const MODULE_EVENT_DOMAIN: &[u8] = b"guard-module-event-v2";
    const MODULE_EVENT_REASON_LOADED: u32 = 1;
    const MODULE_EVENT_REASON_UNLOADED: u32 = 2;
    const MODULE_EVENT_REASON_HEARTBEAT: u32 = 3;
    const MODULE_EVENT_REASON_OVERFLOW: u32 = 4;
    const MODULE_EVENT_REASON_SHUTDOWN: u32 = 5;
    const MODULE_EVENT_REASON_HOOK_READY: u32 = 6;
    const MODULE_EVENT_REASON_HOOK_HEARTBEAT: u32 = 7;
    const MODULE_EVENT_REASON_HOOK_TAMPER: u32 = 8;
    const MODULE_EVENT_REASON_MEMORY_READY: u32 = 9;
    const MODULE_EVENT_REASON_MEMORY_HEARTBEAT: u32 = 10;
    const MODULE_EVENT_REASON_MEMORY_TAMPER: u32 = 11;
    const MODULE_EVENT_REASON_THREAD_PROCESS_READY: u32 = 12;
    const MODULE_EVENT_REASON_THREAD_PROCESS_HEARTBEAT: u32 = 13;
    const MODULE_EVENT_REASON_THREAD_PROCESS_TAMPER: u32 = 14;
    const MODULE_EVENT_REASON_DEBUG_INSTRUMENTATION_READY: u32 = 15;
    const MODULE_EVENT_REASON_DEBUG_INSTRUMENTATION_HEARTBEAT: u32 = 16;
    const MODULE_EVENT_REASON_DEBUG_INSTRUMENTATION_TAMPER: u32 = 17;
    const MODULE_EVENT_REASON_JVM_AWARE_READY: u32 = 18;
    const MODULE_EVENT_REASON_JVM_AWARE_HEARTBEAT: u32 = 19;
    const MODULE_EVENT_REASON_JVM_AWARE_TAMPER: u32 = 20;
    const MODULE_EVENT_REASON_CONTINUOUS_READY: u32 = 21;
    const MODULE_EVENT_REASON_CONTINUOUS_HEARTBEAT: u32 = 22;
    const MODULE_EVENT_REASON_CONTINUOUS_TAMPER: u32 = 23;
    const CONTINUOUS_GUARD_VERSION: u32 = 1;
    const CONTINUOUS_GUARD_ACK_MAGIC: &[u8; 8] = b"NGCGAK01";
    const CONTINUOUS_GUARD_ACK_DOMAIN: &[u8] = b"guard-continuous-guard-ack-v1";
    const CONTINUOUS_GUARD_ACK_PREFIX_LEN: usize = 64;
    const CONTINUOUS_GUARD_ACK_PACKET_LEN: usize = 96;
    const MODULE_EVENT_FLAG_PATH_TRUNCATED: u32 = 1;
    const MODULE_PATH_WCHARS: usize = 2048;
    const MODULE_EVENT_PREFIX_LEN: usize = 48 + MODULE_PATH_WCHARS * 2;
    const MODULE_EVENT_PACKET_LEN: usize = MODULE_EVENT_PREFIX_LEN + 32;
    // У пакетов инициализации свой короткий предельный срок с отказом при его нарушении. При загрузке текстур
    // Minecraft/Forge единственный обработчик Sensor может более 15 секунд вычислять хеш нового исполняемого
    // кода до следующего подписанного события. Используйте ограниченный срок ожидания чтения Runtime вместо
    // бесконечных повторов и отклоняйте отсутствующие, некорректные, устаревшие и неподтверждённые события.
    const MODULE_STREAM_TIMEOUT: Duration = Duration::from_secs(15);
    const MODULE_RUNTIME_EVENT_TIMEOUT: Duration = Duration::from_secs(45);
    const RECONCILE_GRACE: Duration = Duration::from_millis(350);
    // LdrRegisterDllNotification и снимки ToolHelp не используют общую блокировку. Выгрузка принимается лишь
    // после получения её аутентифицированного уведомления; отсутствие модуля без подтверждения выгрузки после
    // этого предела считается вмешательством.
    const UNLOAD_EVENT_GRACE: Duration = Duration::from_secs(4);
    const STILL_ACTIVE_EXIT_CODE: u32 = 259;

    #[derive(Clone, Debug)]
    pub struct WindowsModuleGuardPolicy {
        trusted_roots: Vec<String>,
        guarded_game_root: Option<String>,
        managed_java_root: Option<String>,
        pinned_sensor: (String,String),
        signed_game_natives: HashMap<String,String>,
    }

    #[derive(Clone, Debug)]
    struct LoadedModule {
        base_address: u64,
        size_of_image: u32,
        path: PathBuf,
        normalized_path: String,
    }

    #[derive(Debug)]
    struct ParsedEvent {
        sequence: u64,
        reason: u32,
        flags: u32,
        base_address: u64,
        size_of_image: u32,
        path: PathBuf,
    }

    struct OwnedHandle(HANDLE);

    impl OwnedHandle {
        fn raw(&self) -> HANDLE {
            self.0
        }
    }

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    impl WindowsModuleGuardPolicy {
        pub fn for_command(command: &Command, sensor_path: &Path) -> Result<Self, String> {
            let current_dir = command
                .as_std()
                .get_current_dir()
                .map(PathBuf::from)
                .or_else(|| std::env::current_dir().ok())
                .ok_or_else(|| "Модуль защиты Guard не может определить рабочий каталог JVM".to_string())?;

            let java_executable = resolve_program_path(command.as_std().get_program(), &current_dir);

            let mut roots = Vec::new();
            roots.push(current_dir);
            if let Some(sensor_dir) = sensor_path.parent() {
                roots.push(sensor_dir.to_path_buf());
            }
            if let Some(java_bin) = java_executable.parent() {
                roots.push(java_bin.to_path_buf());
                if let Some(java_home) = java_bin.parent() {
                    roots.push(java_home.to_path_buf());
                }
            }
            if let Some(system_root) = std::env::var_os("SystemRoot").or_else(|| std::env::var_os("WINDIR")) {
                roots.push(PathBuf::from(system_root));
            }

            let mut trusted_roots = Vec::new();
            for root in roots {
                let normalized = normalize_path(&canonical_or_absolute(&root)?);
                if !trusted_roots.iter().any(|existing: &String| existing.eq_ignore_ascii_case(&normalized)) {
                    trusted_roots.push(normalized);
                }
            }
            if trusted_roots.is_empty() {
                return Err("Набор доверенных корневых путей модуля Guard пуст".to_string());
            }
            let java_home = java_executable.parent().and_then(|bin|bin.parent())
                .map(|home|canonical_or_absolute(home).map(|p|normalize_path(&p))).transpose()?;
            let managed_java_root = java_home;
            let pinned_sensor=(normalize_path(&canonical_or_absolute(sensor_path)?),sha256_file(sensor_path)?);
            Ok(Self { trusted_roots, guarded_game_root: None, managed_java_root, pinned_sensor,
                signed_game_natives: HashMap::new() })
        }

        /// Вызывается исключительно для игры с проверенной подписанной политикой Guard. Для ОС/JRE и проверенного
        /// Sensor сохраняются отдельные существующие правила доверия; неподписанные нативные DLL в корне игры таких
        /// исключений не имеют.
        pub fn set_game_native_pins(&mut self, root: &Path, pins: Vec<(PathBuf,String)>) -> Result<(),String> {
            let canonical=canonical_or_absolute(root)?;
            self.guarded_game_root=Some(normalize_path(&canonical));
            for (path,sha) in pins {
                let canonical_path=canonical_or_absolute(&path)?;
                if !canonical_path.starts_with(&canonical) || sha.len()!=64 || !sha.bytes().all(|b|b.is_ascii_hexdigit()) {
                    return Err("Некорректный закреплённый идентификатор нативного Guard для Windows".into());
                }
                let normalized=normalize_path(&canonical_path);
                if self.signed_game_natives.insert(normalized,sha).is_some() {
                    return Err("Повторяющийся подписанный нативный модуль Guard в Windows".into());
                }
            }
            Ok(())
        }

        fn is_trusted_root_path(&self, normalized_path: &str) -> bool {
            self.trusted_roots.iter().any(|root| path_within(normalized_path, root))
        }

        fn validate_loaded_module(&self, path: &Path) -> Result<(String, String), String> {
            let metadata = std::fs::symlink_metadata(path).map_err(|err| {
                format!("Guard не может прочитать сведения о загруженном модуле {}: {err}", path.display())
            })?;
            if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() == 0 {
                return Err(format!(
                    "Module Guard отклонил нестандартный модуль или символическую ссылку {}",
                    path.display()
                ));
            }
            let canonical = canonical_or_absolute(path)?;
            let normalized = normalize_path(&canonical);
            if !self.is_trusted_root_path(&normalized) {
                verify_windows_authenticode_trust(&canonical).map_err(|err| {
                    format!(
                        "Module Guard отклонил модуль вне доверенных каталогов {}: {err}",
                        canonical.display()
                    )
                })?;
            }
            let sha256 = sha256_file(&canonical)?;
            if let Some(root)=&self.guarded_game_root {
                if path_within(&normalized,root) {
                    let from_managed_jre=self.managed_java_root.as_ref().map(|home|path_within(&normalized,home)).unwrap_or(false);
                    let from_guard_sensor=normalized==self.pinned_sensor.0 && sha256==self.pinned_sensor.1;
                    // Образы Java Runtime относятся к независимо проверенной Managed Java, а точная DLL аутентифицированного
                    // Sensor закреплена. Для любого другого нативного образа в корне игры требуется подписанный хеш.
                    if !from_managed_jre && !from_guard_sensor && self.signed_game_natives.get(&normalized)!=Some(&sha256) {
                        return Err(format!("Загруженная нативная DLL Guard в Windows не подписана для этой сборки: {}",canonical.display()));
                    }
                }
            }
            Ok((normalized, sha256))
        }
    }

    pub fn policy_for_command(command: &Command, sensor_path: &Path) -> Result<WindowsModuleGuardPolicy, String> {
        WindowsModuleGuardPolicy::for_command(command, sensor_path)
    }

    pub async fn arm_module_guard(
        mut server: NamedPipeServer,
        mut secret: [u8; 32],
        pid: u32,
        policy: WindowsModuleGuardPolicy,
        runtime_policy: crate::RuntimeProcessPolicyGuard,
    ) -> Result<WindowsModuleGuardSession, String> {
        let baseline = module_snapshot(pid)?;
        let mut baseline_hashes = Vec::with_capacity(baseline.len());
        for module in &baseline {
            let (normalized, sha256) = policy.validate_loaded_module(&module.path)?;
            if !normalized.eq_ignore_ascii_case(&module.normalized_path) {
                return Err(format!(
                    "Module Guard: канонический путь {} отличается от базового",
                    module.path.display()
                ));
            }
            baseline_hashes.push((module.base_address, sha256));
        }
        baseline_hashes.sort_unstable_by_key(|(base, _)| *base);

        let module_set_sha256 = module_set_sha256(&baseline);
        let mut event_chain = Sha256::new();
        event_chain.update(b"Launcher Module Guard event-chain v1\0");
        event_chain.update(module_set_sha256.as_bytes());
        for (base, sha256) in &baseline_hashes {
            event_chain.update(base.to_le_bytes());
            event_chain.update(sha256.as_bytes());
        }
        let initial_chain = hex::encode(event_chain.finalize());
        let report = WindowsModuleGuardReport {
            version: GUARD_MODULE_GUARD_VERSION,
            active: true,
            healthy: true,
            baseline_module_count: baseline.len().min(u32::MAX as usize) as u32,
            current_module_count: baseline.len().min(u32::MAX as usize) as u32,
            event_chain_sha256: initial_chain.clone(),
            module_set_sha256,
            last_heartbeat_unix_ms: now_unix_ms(),
            ..WindowsModuleGuardReport::default()
        };
        let state = Arc::new(Mutex::new(report));

        let mut ack = [0u8; 48];
        ack[..8].copy_from_slice(MODULE_GUARD_ARM_MAGIC);
        ack[8..12].copy_from_slice(&SENSOR_PROTOCOL_VERSION.to_le_bytes());
        ack[12..16].copy_from_slice(&pid.to_le_bytes());
        let mut mac = HmacSha256::new_from_slice(&secret)
            .map_err(|_| "Ошибка инициализации HMAC при активации Module Guard".to_string())?;
        mac.update(MODULE_GUARD_ARM_DOMAIN);
        mac.update(&SENSOR_PROTOCOL_VERSION.to_le_bytes());
        mac.update(&pid.to_le_bytes());
        ack[16..].copy_from_slice(&mac.finalize().into_bytes());
        server
            .write_all(&ack)
            .await
            .map_err(|err| format!("Ошибка записи подтверждения активации Module Guard: {err}"))?;
        server
            .flush()
            .await
            .map_err(|err| format!("Ошибка сброса подтверждения активации Module Guard: {err}"))?;
        ack.zeroize();

        // Agent_OnLoad не может вернуться, пока внутрипроцессный
        // aggressive hook engine не подтвердит готовность. Поэтому
        // первый аутентифицированный пакет потока обязан быть HOOK_READY.
        let mut ready_packet = [0u8; MODULE_EVENT_PACKET_LEN];
        timeout(MODULE_STREAM_TIMEOUT, server.read_exact(&mut ready_packet))
            .await
            .map_err(|_| "Превышено время ожидания подтверждения готовности подсистемы перехвата Guard".to_string())?
            .map_err(|err| format!("Не удалось прочитать подтверждение готовности механизма перехватов Guard: {err}"))?;
        let ready_event = parse_event_packet(&ready_packet, &secret, pid, 1)?;
        if ready_event.reason != MODULE_EVENT_REASON_HOOK_READY {
            return Err(format!(
                "Guard Hook Engine: первым событием ожидалось HOOK_READY, получено {}",
                ready_event.reason
            ));
        }
        let hook_digest = hook_digest_from_event(&ready_event)?;
        if ready_event.flags == 0 || ready_event.size_of_image == 0 {
            return Err("Модуль перехвата Guard активирован, но не обнаружены перехваченные модули или слоты".to_string());
        }
        let mut ready_chain = [0u8; 32];
        if let Ok(bytes) = hex::decode(&initial_chain) {
            if bytes.len() == ready_chain.len() {
                ready_chain.copy_from_slice(&bytes);
            }
        }
        let mut continuous_chain = [0u8; 32];
        continuous_chain = advance_continuous_event_chain(continuous_chain, &ready_packet);
        ready_chain = advance_event_chain(ready_chain, &ready_packet, &hook_digest);
        update_counter(&state, |report| {
            report.event_count = 1;
            report.last_sequence = 1;
            report.event_chain_sha256 = hex::encode(ready_chain);
            report.hook_engine.active = true;
            report.hook_engine.healthy = true;
            report.hook_engine.hooked_module_count = ready_event.flags;
            report.hook_engine.hooked_slot_count = ready_event.size_of_image;
            report.hook_engine.intercepted_call_count = ready_event.base_address;
            report.hook_engine.integrity_check_count = 1;
            report.hook_engine.hook_set_sha256 = hook_digest;
        });
        ready_packet.zeroize();

        // Memory Integrity тоже должна включиться до завершения Agent_OnLoad. Второй
        // аутентифицированный пакет — обязательное доказательство MEMORY_READY.
        let mut memory_ready_packet = [0u8; MODULE_EVENT_PACKET_LEN];
        timeout(MODULE_STREAM_TIMEOUT, server.read_exact(&mut memory_ready_packet))
            .await
            .map_err(|_| "Превышено время ожидания подтверждения готовности проверки целостности памяти Guard".to_string())?
            .map_err(|err| format!("Не удалось прочитать подтверждение готовности контроля целостности памяти Guard: {err}"))?;
        let memory_ready_event = parse_event_packet(&memory_ready_packet, &secret, pid, 2)?;
        if memory_ready_event.reason != MODULE_EVENT_REASON_MEMORY_READY {
            return Err(format!(
                "Guard Memory Integrity: вторым событием ожидалось MEMORY_READY, получено {}",
                memory_ready_event.reason
            ));
        }
        let memory_ready = memory_report_from_event(&memory_ready_event)?;
        if memory_ready.executable_region_count == 0 || memory_ready.image_code_region_count == 0 {
            return Err("Контроль целостности памяти Guard активирован без покрытия исполняемого кода".to_string());
        }
        continuous_chain = advance_continuous_event_chain(continuous_chain, &memory_ready_packet);
        ready_chain = advance_event_chain(
            ready_chain,
            &memory_ready_packet,
            &memory_ready.code_set_sha256,
        );
        update_counter(&state, |report| {
            report.event_count = 2;
            report.last_sequence = 2;
            report.event_chain_sha256 = hex::encode(ready_chain);
            report.memory_integrity = memory_ready;
        });
        memory_ready_packet.zeroize();

        // Thread & Process Integrity — третье обязательное доказательство запуска.
        // Sensor проверяет происхождение потоков внутри процесса, родитель сверяет
        // дерево потомков с Job Object, запрещающим выход из задания.
        let mut thread_ready_packet = [0u8; MODULE_EVENT_PACKET_LEN];
        timeout(MODULE_STREAM_TIMEOUT, server.read_exact(&mut thread_ready_packet))
            .await
            .map_err(|_| "Превышено время ожидания подтверждения готовности проверки потоков и процессов Guard".to_string())?
            .map_err(|err| format!("Не удалось прочитать подтверждение готовности потоков и процессов Guard: {err}"))?;
        let thread_ready_event = parse_event_packet(&thread_ready_packet, &secret, pid, 3)?;
        if thread_ready_event.reason != MODULE_EVENT_REASON_THREAD_PROCESS_READY {
            return Err(format!(
                "Guard Thread & Process Integrity: третьим событием ожидалось THREAD_PROCESS_READY, получено {}",
                thread_ready_event.reason
            ));
        }
        let process_tree = runtime_policy.verify_process_tree(pid)?;
        let mut thread_ready = thread_process_report_from_event(&thread_ready_event)?;
        if thread_ready.current_thread_count == 0 || thread_ready.baseline_thread_count == 0 {
            return Err("Контроль потоков и процессов Guard активирован без отслеживания потоков".to_string());
        }
        thread_ready.active = true;
        thread_ready.healthy = true;
        thread_ready.baseline_process_count = process_tree.process_count;
        thread_ready.current_process_count = process_tree.process_count;
        thread_ready.descendant_process_count = process_tree.descendant_count;
        thread_ready.descendant_process_peak = process_tree.descendant_count;
        thread_ready.job_bound = process_tree.job_bound;
        thread_ready.breakaway_allowed = runtime_policy.report().breakaway_allowed;
        thread_ready.process_tree_sha256 = process_tree.process_tree_sha256.clone();
        continuous_chain = advance_continuous_event_chain(continuous_chain, &thread_ready_packet);
        ready_chain = advance_event_chain(
            ready_chain,
            &thread_ready_packet,
            &thread_ready.thread_set_sha256,
        );
        update_counter(&state, |report| {
            report.event_count = 3;
            report.last_sequence = 3;
            report.event_chain_sha256 = hex::encode(ready_chain);
            report.thread_process_integrity = thread_ready;
        });
        thread_ready_packet.zeroize();

        // Debug & Instrumentation Guard — четвёртое обязательное
        // доказательство. Agent_OnLoad завершается только после подтверждения
        // Sensor отсутствия отладчика и отключения JVM attach лаунчером.
        let mut debug_ready_packet = [0u8; MODULE_EVENT_PACKET_LEN];
        timeout(MODULE_STREAM_TIMEOUT, server.read_exact(&mut debug_ready_packet))
            .await
            .map_err(|_| "Превышено время ожидания подтверждения готовности защиты от отладки и инструментирования Guard".to_string())?
            .map_err(|err| format!("Не удалось прочитать подтверждение готовности защиты от отладки и инструментирования Guard: {err}"))?;
        let debug_ready_event = parse_event_packet(&debug_ready_packet, &secret, pid, 4)?;
        if debug_ready_event.reason != MODULE_EVENT_REASON_DEBUG_INSTRUMENTATION_READY {
            return Err(format!(
                "Guard Debug & Instrumentation: четвёртым событием ожидалось DEBUG_INSTRUMENTATION_READY, получено {}",
                debug_ready_event.reason
            ));
        }
        let debug_ready = debug_instrumentation_report_from_event(&debug_ready_event)?;
        if debug_ready.debugger_present
            || debug_ready.remote_debugger_present
            || debug_ready.debug_port_present
            || debug_ready.debug_object_present
            || !debug_ready.debug_flags_no_debug_inherit
        {
            return Err("Защита от отладки и инструментирования Guard активирована при обнаруженном отладчике".to_string());
        }
        continuous_chain = advance_continuous_event_chain(continuous_chain, &debug_ready_packet);
        ready_chain = advance_event_chain(
            ready_chain,
            &debug_ready_packet,
            &debug_ready.state_sha256,
        );
        update_counter(&state, |report| {
            report.event_count = 4;
            report.last_sequence = 4;
            report.event_chain_sha256 = hex::encode(ready_chain);
            report.debug_instrumentation = debug_ready;
        });
        debug_ready_packet.zeroize();

        // JVM-Aware Protection — пятое обязательное доказательство.
        // Sensor определил jvm.dll и основную версию Java до
        // активации перехватов, поэтому последующие исполняемые
        // переходы MEM_PRIVATE можно отнести к HotSpot, а не слепо
        // разрешать по факту VirtualAlloc/VirtualProtect.
        let mut jvm_ready_packet = [0u8; MODULE_EVENT_PACKET_LEN];
        timeout(MODULE_STREAM_TIMEOUT, server.read_exact(&mut jvm_ready_packet))
            .await
            .map_err(|_| "Превышено время ожидания подтверждения готовности защиты JVM в Guard".to_string())?
            .map_err(|err| format!("Не удалось прочитать подтверждение готовности защиты Guard с учётом JVM: {err}"))?;
        let jvm_ready_event = parse_event_packet(&jvm_ready_packet, &secret, pid, 5)?;
        if jvm_ready_event.reason != MODULE_EVENT_REASON_JVM_AWARE_READY {
            return Err(format!(
                "Guard JVM-Aware Protection: пятым событием ожидалось JVM_AWARE_READY, получено {}",
                jvm_ready_event.reason
            ));
        }
        let jvm_ready = jvm_aware_report_from_event(&jvm_ready_event)?;
        if !jvm_ready.certified_major || !crate::GUARD_CERTIFIED_JAVA_MAJORS.contains(&jvm_ready.java_major) {
            return Err(format!(
                "Guard: отклонена несертифицированная основная версия Java {}",
                jvm_ready.java_major
            ));
        }
        continuous_chain = advance_continuous_event_chain(continuous_chain, &jvm_ready_packet);
        ready_chain = advance_event_chain(
            ready_chain,
            &jvm_ready_packet,
            &jvm_ready.state_sha256,
        );
        update_counter(&state, |report| {
            report.event_count = 5;
            report.last_sequence = 5;
            report.event_chain_sha256 = hex::encode(ready_chain);
            report.jvm_aware = jvm_ready;
        });
        jvm_ready_packet.zeroize();

        // Continuous Guard — шестое обязательное доказательство запуска.
        // Оно содержит независимо вычисленный Sensor дайджест всех отправленных
        // аутентифицированных пакетов. Родитель должен получить ту же цепочку
        // и вернуть подписанный ACK до завершения Agent_OnLoad.
        let mut continuous_ready_packet = [0u8; MODULE_EVENT_PACKET_LEN];
        timeout(MODULE_STREAM_TIMEOUT, server.read_exact(&mut continuous_ready_packet))
            .await
            .map_err(|_| "Превышено время ожидания подтверждения готовности непрерывной защиты Guard".to_string())?
            .map_err(|err| format!("Не удалось прочитать подтверждение готовности непрерывной защиты Guard: {err}"))?;
        let continuous_ready_event = parse_event_packet(&continuous_ready_packet, &secret, pid, 6)?;
        if continuous_ready_event.reason != MODULE_EVENT_REASON_CONTINUOUS_READY {
            return Err(format!(
                "Непрерывная защита Guard: шестым событием ожидалось CONTINUOUS_READY, получено {}",
                continuous_ready_event.reason
            ));
        }
        if continuous_ready_event.flags != CONTINUOUS_GUARD_VERSION
            || continuous_ready_event.base_address != 0
            || continuous_ready_event.size_of_image != 0
        {
            return Err("Не совпадают метаданные готовности непрерывной защиты Guard".to_string());
        }
        let continuous_pre_digest = continuous_digest_from_event(&continuous_ready_event)?;
        if continuous_pre_digest != hex::encode(continuous_chain) {
            return Err("Не совпадает цепочка событий при запуске непрерывного контроля Guard".to_string());
        }
        continuous_chain = advance_continuous_event_chain(continuous_chain, &continuous_ready_packet);
        ready_chain = advance_event_chain(
            ready_chain,
            &continuous_ready_packet,
            &continuous_pre_digest,
        );
        let guard_sequence = 1u64;
        write_continuous_guard_ack(
            &mut server,
            &secret,
            pid,
            guard_sequence,
            continuous_ready_event.sequence,
            continuous_chain,
        )
        .await?;
        let continuous_now = now_unix_ms();
        update_counter(&state, |report| {
            report.event_count = 6;
            report.last_sequence = 6;
            report.event_chain_sha256 = hex::encode(ready_chain);
            report.continuous_guard = crate::WindowsContinuousGuardReport {
                version: crate::GUARD_CONTINUOUS_GUARD_VERSION,
                active: true,
                healthy: true,
                sensor_heartbeat_count: 1,
                guard_heartbeat_count: 1,
                cross_check_count: 1,
                last_sensor_sequence: continuous_ready_event.sequence,
                last_guard_sequence: guard_sequence,
                sensor_event_chain_sha256: hex::encode(continuous_chain),
                last_cross_check_sha256: hex::encode(continuous_chain),
                last_sensor_heartbeat_unix_ms: continuous_now,
                last_guard_heartbeat_unix_ms: continuous_now,
                violation_count: 0,
                last_violation: String::new(),
            };
        });
        continuous_ready_packet.zeroize();

        let expected = baseline
            .into_iter()
            .map(|module| (module.base_address, module.normalized_path))
            .collect::<HashMap<_, _>>();
        let task_state = state.clone();
        tokio::spawn(async move {
            monitor_loop(
                &mut server,
                &mut secret,
                pid,
                policy,
                runtime_policy,
                MonitorInitialState {
                    expected,
                    continuous_chain,
                    guard_sequence,
                },
                task_state,
            )
            .await;
            secret.zeroize();
        });

        Ok(WindowsModuleGuardSession { state })
    }

    struct MonitorInitialState {
        expected: HashMap<u64, String>,
        continuous_chain: [u8; 32],
        guard_sequence: u64,
    }

    async fn monitor_loop(
        server: &mut NamedPipeServer,
        secret: &mut [u8; 32],
        pid: u32,
        policy: WindowsModuleGuardPolicy,
        runtime_policy: crate::RuntimeProcessPolicyGuard,
        initial: MonitorInitialState,
        state: Arc<Mutex<WindowsModuleGuardReport>>,
    ) {
        let MonitorInitialState {
            mut expected,
            mut continuous_chain,
            mut guard_sequence,
        } = initial;
        let mut packet = [0u8; MODULE_EVENT_PACKET_LEN];
        let mut expected_sequence = lock_report(&state).last_sequence.saturating_add(1);
        let mut last_module_event = Instant::now() - RECONCILE_GRACE;
        let mut pending_unload_notifications: HashMap<u64, Instant> = HashMap::new();
        let mut event_chain = {
            let report = lock_report(&state);
            let mut decoded = [0u8; 32];
            if let Ok(bytes) = hex::decode(&report.event_chain_sha256) {
                if bytes.len() == decoded.len() {
                    decoded.copy_from_slice(&bytes);
                }
            }
            decoded
        };

        loop {
            packet.fill(0);
            let read = timeout(MODULE_RUNTIME_EVENT_TIMEOUT, server.read_exact(&mut packet)).await;
            match read {
                Err(_) => {
                    if process_alive(pid) {
                        let reason = debug_aware_stream_failure(pid, "Module Guard: превышено время ожидания сигнала работоспособности");
                        fail_closed(&state, pid, &reason, 0);
                    } else {
                        mark_stopped(&state);
                    }
                    return;
                }
                Ok(Err(err)) => {
                    if process_alive(pid) {
                        let reason = debug_aware_stream_failure(
                            pid,
                            &format!("Поток событий Module Guard отключился: {err}"),
                        );
                        fail_closed(&state, pid, &reason, 0);
                    } else {
                        mark_stopped(&state);
                    }
                    return;
                }
                Ok(Ok(_)) => {}
            }

            let event = match parse_event_packet(&packet, secret, pid, expected_sequence) {
                Ok(event) => event,
                Err(err) => {
                    fail_closed(&state, pid, &err, 0);
                    return;
                }
            };
            expected_sequence = expected_sequence.saturating_add(1);

            let continuous_chain_before = continuous_chain;
            let mut module_hash = String::new();
            let event_result = match event.reason {
                MODULE_EVENT_REASON_LOADED => {
                    last_module_event = Instant::now();
                    if event.flags & MODULE_EVENT_FLAG_PATH_TRUNCATED != 0 {
                        Err("Module Guard получил усечённый путь к DLL".to_string())
                    } else if event.base_address == 0
                        || event.size_of_image == 0
                        || event.path.as_os_str().is_empty()
                    {
                        Err("Module Guard получил некорректное событие загрузки DLL".to_string())
                    } else {
                        match policy.validate_loaded_module(&event.path) {
                            Ok((normalized, sha256)) => {
                                // Повторное использование базового адреса до аутентифицированного уведомления о выгрузке не может
                                // незаметно снять ожидание проверки несоответствия.
                                if pending_unload_notifications.contains_key(&event.base_address) {
                                    fail_closed(&state, pid, "Module Guard: базовый адрес модуля использован повторно до подтверждённой выгрузки", 0);
                                    return;
                                }
                                module_hash = sha256;
                                expected.insert(event.base_address, normalized);
                                update_counter(&state, |report| report.load_events += 1);
                                Ok(())
                            }
                            Err(err) => Err(err),
                        }
                    }
                }
                MODULE_EVENT_REASON_UNLOADED => {
                    last_module_event = Instant::now();
                    if event.base_address == 0 {
                        Err("Module Guard получил некорректное событие выгрузки DLL".to_string())
                    } else if expected.remove(&event.base_address).is_none() {
                        Err(format!(
                            "Module Guard: обнаружена выгрузка неизвестного модуля с базовым адресом 0x{:X}",
                            event.base_address
                        ))
                    } else {
                        pending_unload_notifications.remove(&event.base_address);
                        update_counter(&state, |report| report.unload_events += 1);
                        Ok(())
                    }
                }
                MODULE_EVENT_REASON_HEARTBEAT => {
                    update_counter(&state, |report| {
                        report.heartbeat_count += 1;
                        report.last_heartbeat_unix_ms = now_unix_ms();
                    });
                    if last_module_event.elapsed() >= RECONCILE_GRACE {
                        reconcile_snapshot(
                            pid,
                            &mut expected,
                            &mut pending_unload_notifications,
                            &policy,
                            &state,
                        )
                    } else {
                        Ok(())
                    }
                }
                MODULE_EVENT_REASON_HOOK_READY => {
                    Err("Подсистема перехвата Guard повторно отправила HOOK_READY".to_string())
                }
                MODULE_EVENT_REASON_HOOK_HEARTBEAT => {
                    match hook_digest_from_event(&event) {
                        Err(err) => Err(err),
                        Ok(digest) if event.flags == 0 || event.size_of_image == 0 => {
                            let _ = digest;
                            Err("Сигнал состояния подсистемы перехвата Guard сообщил об отсутствии покрытия".to_string())
                        }
                        Ok(digest) => {
                            module_hash = digest.clone();
                            update_counter(&state, |report| {
                                report.hook_engine.active = true;
                                report.hook_engine.healthy = true;
                                report.hook_engine.hooked_module_count = event.flags;
                                report.hook_engine.hooked_slot_count = event.size_of_image;
                                report.hook_engine.intercepted_call_count = event.base_address;
                                report.hook_engine.integrity_check_count = report
                                    .hook_engine
                                    .integrity_check_count
                                    .saturating_add(1);
                                report.hook_engine.hook_set_sha256 = digest;
                            });
                            Ok(())
                        }
                    }
                }
                MODULE_EVENT_REASON_HOOK_TAMPER => {
                    let detail = event.path.to_string_lossy();
                    Err(if detail.is_empty() {
                        "Guard: нарушена целостность движка перехватов".to_string()
                    } else {
                        format!("Нарушение целостности подсистемы перехвата Guard: {detail}")
                    })
                }
                MODULE_EVENT_REASON_MEMORY_READY => {
                    Err("Проверка целостности памяти Guard повторно отправила MEMORY_READY".to_string())
                }
                MODULE_EVENT_REASON_MEMORY_HEARTBEAT => {
                    match memory_report_from_event(&event) {
                        Err(err) => Err(err),
                        Ok(memory) if memory.executable_region_count == 0 || memory.image_code_region_count == 0 => {
                            Err("Сигнал состояния проверки памяти Guard сообщил об отсутствии покрытия".to_string())
                        }
                        Ok(mut memory) => {
                            module_hash = memory.code_set_sha256.clone();
                            update_counter(&state, |report| {
                                memory.active = true;
                                memory.healthy = true;
                                memory.integrity_check_count = report
                                    .memory_integrity
                                    .integrity_check_count
                                    .saturating_add(1);
                                memory.violation_count = report.memory_integrity.violation_count;
                                report.memory_integrity = memory;
                            });
                            Ok(())
                        }
                    }
                }
                MODULE_EVENT_REASON_MEMORY_TAMPER => {
                    let detail = event.path.to_string_lossy();
                    Err(if detail.is_empty() {
                        "Guard: обнаружено нарушение целостности памяти Runtime".to_string()
                    } else {
                        format!("Проверка целостности памяти Guard обнаружила изменение Runtime: {detail}")
                    })
                }
                MODULE_EVENT_REASON_THREAD_PROCESS_READY => {
                    Err("Проверка потоков и процессов Guard повторно отправила THREAD_PROCESS_READY".to_string())
                }
                MODULE_EVENT_REASON_THREAD_PROCESS_HEARTBEAT => {
                    match thread_process_report_from_event(&event) {
                        Err(err) => Err(err),
                        Ok(thread_report) if thread_report.current_thread_count == 0 => {
                            Err("Сигнал состояния проверки потоков и процессов Guard сообщил об отсутствии активных потоков".to_string())
                        }
                        Ok(mut thread_report) => {
                            match runtime_policy.verify_process_tree(pid) {
                                Err(err) => Err(format!(
                                    "Guard: не удалось проверить дерево процессов и потоков: {err}"
                                )),
                                Ok(tree) => {
                                    module_hash = thread_report.thread_set_sha256.clone();
                                    update_counter(&state, |report| {
                                        let previous = &report.thread_process_integrity;
                                        let process_changed = !previous.process_tree_sha256.is_empty()
                                            && previous.process_tree_sha256 != tree.process_tree_sha256;
                                        thread_report.active = true;
                                        thread_report.healthy = true;
                                        thread_report.baseline_process_count = previous.baseline_process_count;
                                        thread_report.current_process_count = tree.process_count;
                                        thread_report.descendant_process_count = tree.descendant_count;
                                        thread_report.descendant_process_peak = previous
                                            .descendant_process_peak
                                            .max(tree.descendant_count);
                                        thread_report.process_transition_count = previous
                                            .process_transition_count
                                            .saturating_add(u64::from(process_changed));
                                        thread_report.violation_count = previous.violation_count;
                                        thread_report.job_bound = tree.job_bound;
                                        thread_report.breakaway_allowed = runtime_policy.report().breakaway_allowed;
                                        thread_report.process_tree_sha256 = tree.process_tree_sha256;
                                        report.thread_process_integrity = thread_report;
                                    });
                                    Ok(())
                                }
                            }
                        }
                    }
                }
                MODULE_EVENT_REASON_THREAD_PROCESS_TAMPER => {
                    let detail = event.path.to_string_lossy();
                    Err(if detail.is_empty() {
                        "Guard: при проверке целостности потоков и процессов обнаружен подозрительный переход состояния Runtime".to_string()
                    } else {
                        format!(
                            "Guard: обнаружен подозрительный переход Runtime: {detail}"
                        )
                    })
                }
                MODULE_EVENT_REASON_DEBUG_INSTRUMENTATION_READY => {
                    Err("Защита от отладки Guard повторно отправила DEBUG_INSTRUMENTATION_READY".to_string())
                }
                MODULE_EVENT_REASON_DEBUG_INSTRUMENTATION_HEARTBEAT => {
                    match debug_instrumentation_report_from_event(&event) {
                        Err(err) => Err(err),
                        Ok(mut debug_report) => {
                            module_hash = debug_report.state_sha256.clone();
                            update_counter(&state, |report| {
                                debug_report.active = true;
                                debug_report.healthy = true;
                                debug_report.attach_mechanism_disabled = true;
                                debug_report.blocked_startup_instrumentation_count = report
                                    .debug_instrumentation
                                    .blocked_startup_instrumentation_count;
                                debug_report.violation_count = report.debug_instrumentation.violation_count;
                                report.debug_instrumentation = debug_report;
                            });
                            Ok(())
                        }
                    }
                }
                MODULE_EVENT_REASON_DEBUG_INSTRUMENTATION_TAMPER => {
                    let detail = event.path.to_string_lossy();
                    Err(if detail.is_empty() {
                        "Guard Debug & Instrumentation Guard: обнаружено нежелательное вмешательство отладки или инструментирования".to_string()
                    } else {
                        format!(
                            "Guard: обнаружено неразрешённое подключение отладки или инструментирования: {detail}"
                        )
                    })
                }
                MODULE_EVENT_REASON_JVM_AWARE_READY => {
                    Err("Защита JVM в Guard повторно отправила JVM_AWARE_READY".to_string())
                }
                MODULE_EVENT_REASON_JVM_AWARE_HEARTBEAT => {
                    match jvm_aware_report_from_event(&event) {
                        Err(err) => Err(err),
                        Ok(mut jvm_report) => {
                            module_hash = jvm_report.state_sha256.clone();
                            update_counter(&state, |report| {
                                jvm_report.active = true;
                                jvm_report.healthy = true;
                                jvm_report.violation_count = report.jvm_aware.violation_count;
                                report.jvm_aware = jvm_report;
                            });
                            Ok(())
                        }
                    }
                }
                MODULE_EVENT_REASON_JVM_AWARE_TAMPER => {
                    let detail = event.path.to_string_lossy();
                    Err(if detail.is_empty() {
                        "Guard: отклонён переход памяти в исполняемое состояние вне JVM".to_string()
                    } else {
                        format!(
                            "Guard: отклонён переход памяти в исполняемое состояние вне JVM: {detail}"
                        )
                    })
                }
                MODULE_EVENT_REASON_CONTINUOUS_READY => {
                    Err("Непрерывная защита Guard повторно отправила CONTINUOUS_READY".to_string())
                }
                MODULE_EVENT_REASON_CONTINUOUS_HEARTBEAT => {
                    if event.flags != CONTINUOUS_GUARD_VERSION || event.size_of_image != 0 {
                        Err("Не совпадают метаданные сигнала активности непрерывного контроля Guard".to_string())
                    } else if event.base_address != guard_sequence {
                        Err(format!(
                            "Непрерывная защита Guard: нарушение последовательности Guard; ожидалось {guard_sequence}, получено {}",
                            event.base_address
                        ))
                    } else {
                        match continuous_digest_from_event(&event) {
                            Err(err) => Err(err),
                            Ok(digest) if digest != hex::encode(continuous_chain_before) => {
                                Err("Не совпадают результаты перекрёстной проверки цепочки событий непрерывного контроля Guard".to_string())
                            }
                            Ok(digest) => {
                                module_hash = digest;
                                Ok(())
                            }
                        }
                    }
                }
                MODULE_EVENT_REASON_CONTINUOUS_TAMPER => {
                    let detail = event.path.to_string_lossy();
                    Err(if detail.is_empty() {
                        "Guard: перекрёстная проверка Sensor и Guard завершилась ошибкой".to_string()
                    } else {
                        format!("Не удалось сопоставить данные сенсора и непрерывной защиты Guard: {detail}")
                    })
                }
                MODULE_EVENT_REASON_OVERFLOW => {
                    let dropped = event.base_address.max(event.flags as u64);
                    Err(format!("Переполнен кольцевой буфер сенсора Module Guard: потеряно событий: {dropped}"))
                }
                MODULE_EVENT_REASON_SHUTDOWN => Ok(()),
                other => Err(format!("Module Guard получил неподдерживаемый код причины события: {other}")),
            };

            if let Err(err) = event_result {
                let dropped = if event.reason == MODULE_EVENT_REASON_OVERFLOW {
                    event.base_address.max(event.flags as u64)
                } else {
                    0
                };
                // Classify authenticated event failures by the wire reason, not localized text.
                let subsystem = match event.reason {
                    MODULE_EVENT_REASON_HOOK_READY | MODULE_EVENT_REASON_HOOK_HEARTBEAT | MODULE_EVENT_REASON_HOOK_TAMPER => Some("Hook Engine"),
                    MODULE_EVENT_REASON_MEMORY_READY | MODULE_EVENT_REASON_MEMORY_HEARTBEAT | MODULE_EVENT_REASON_MEMORY_TAMPER => Some("Memory Integrity"),
                    MODULE_EVENT_REASON_THREAD_PROCESS_READY | MODULE_EVENT_REASON_THREAD_PROCESS_HEARTBEAT | MODULE_EVENT_REASON_THREAD_PROCESS_TAMPER => Some("Thread & Process Integrity"),
                    MODULE_EVENT_REASON_DEBUG_INSTRUMENTATION_READY | MODULE_EVENT_REASON_DEBUG_INSTRUMENTATION_HEARTBEAT | MODULE_EVENT_REASON_DEBUG_INSTRUMENTATION_TAMPER => Some("Debug & Instrumentation Guard"),
                    MODULE_EVENT_REASON_JVM_AWARE_READY | MODULE_EVENT_REASON_JVM_AWARE_HEARTBEAT | MODULE_EVENT_REASON_JVM_AWARE_TAMPER => Some("JVM-Aware Protection"),
                    _ => None,
                };
                let reason = match subsystem {
                    Some(label) => format!("{label}: {err}"),
                    None => err,
                };
                fail_closed(&state, pid, &reason, dropped);
                return;
            }

            let next_continuous_chain = advance_continuous_event_chain(continuous_chain, &packet);
            if event.reason == MODULE_EVENT_REASON_CONTINUOUS_HEARTBEAT {
                let next_guard_sequence = match guard_sequence.checked_add(1) {
                    Some(value) => value,
                    None => {
                        fail_closed(&state, pid, "Guard: переполнение последовательности событий защиты", 0);
                        return;
                    }
                };
                if let Err(err) = write_continuous_guard_ack(
                    server,
                    secret,
                    pid,
                    next_guard_sequence,
                    event.sequence,
                    next_continuous_chain,
                )
                .await
                {
                    fail_closed(&state, pid, &err, 0);
                    return;
                }
                guard_sequence = next_guard_sequence;
                let now = now_unix_ms();
                update_counter(&state, |report| {
                    report.continuous_guard.active = true;
                    report.continuous_guard.healthy = true;
                    report.continuous_guard.sensor_heartbeat_count = report
                        .continuous_guard
                        .sensor_heartbeat_count
                        .saturating_add(1);
                    report.continuous_guard.guard_heartbeat_count = report
                        .continuous_guard
                        .guard_heartbeat_count
                        .saturating_add(1);
                    report.continuous_guard.cross_check_count = report
                        .continuous_guard
                        .cross_check_count
                        .saturating_add(1);
                    report.continuous_guard.last_sensor_sequence = event.sequence;
                    report.continuous_guard.last_guard_sequence = guard_sequence;
                    report.continuous_guard.last_cross_check_sha256 = hex::encode(next_continuous_chain);
                    report.continuous_guard.last_sensor_heartbeat_unix_ms = now;
                    report.continuous_guard.last_guard_heartbeat_unix_ms = now;
                });
            }
            continuous_chain = next_continuous_chain;
            event_chain = advance_event_chain(event_chain, &packet, &module_hash);
            update_counter(&state, |report| {
                report.event_count += 1;
                report.last_sequence = event.sequence;
                report.event_chain_sha256 = hex::encode(event_chain);
                report.continuous_guard.sensor_event_chain_sha256 = hex::encode(continuous_chain);
            });
            if event.reason == MODULE_EVENT_REASON_SHUTDOWN {
                mark_stopped(&state);
                return;
            }
        }
    }

    fn hook_digest_from_event(event: &ParsedEvent) -> Result<String, String> {
        let digest = event.path.to_string_lossy().to_string();
        if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("Некорректная контрольная сумма набора перехватов Guard".to_string());
        }
        Ok(digest.to_ascii_lowercase())
    }

    fn memory_report_from_event(event: &ParsedEvent) -> Result<crate::WindowsMemoryIntegrityReport, String> {
        let payload = event.path.to_string_lossy();
        let mut fields = payload.split('|');
        let code_set_sha256 = validate_memory_digest(
            fields.next().ok_or_else(|| "Guard Memory Integrity: отсутствует хеш набора кода".to_string())?,
            "code-set",
        )?;
        let executable_map_sha256 = validate_memory_digest(
            fields.next().ok_or_else(|| "Guard Memory Integrity: отсутствует хеш карты исполняемых областей".to_string())?,
            "executable-map",
        )?;
        let dynamic_executable_region_count = fields
            .next()
            .ok_or_else(|| "Guard Memory Integrity: отсутствует число динамических областей".to_string())?
            .parse::<u32>()
            .map_err(|_| "Проверка памяти Guard получила некорректное число динамических областей".to_string())?;
        let rwx_region_count = fields
            .next()
            .ok_or_else(|| "Guard Memory Integrity: отсутствует число областей RWX".to_string())?
            .parse::<u32>()
            .map_err(|_| "Проверка памяти Guard получила некорректное число областей RWX".to_string())?;
        let observed_transition_count = fields
            .next()
            .ok_or_else(|| "Guard Memory Integrity: отсутствует число переходов".to_string())?
            .parse::<u64>()
            .map_err(|_| "Проверка памяти Guard получила некорректное число переходов".to_string())?;
        if fields.next().is_some() {
            return Err("Некорректные данные проверки целостности памяти Guard".to_string());
        }
        Ok(crate::WindowsMemoryIntegrityReport {
            version: crate::GUARD_MEMORY_INTEGRITY_VERSION,
            active: true,
            healthy: true,
            executable_region_count: event.flags,
            image_code_region_count: event.size_of_image,
            dynamic_executable_region_count,
            rwx_region_count,
            executable_bytes: event.base_address,
            observed_transition_count,
            integrity_check_count: 1,
            violation_count: 0,
            code_set_sha256,
            executable_map_sha256,
            last_violation: String::new(),
        })
    }

    fn thread_process_report_from_event(
        event: &ParsedEvent,
    ) -> Result<crate::WindowsThreadProcessIntegrityReport, String> {
        let payload = event.path.to_string_lossy();
        let mut fields = payload.split('|');
        let thread_set_sha256 = validate_thread_process_digest(
            fields
                .next()
                .ok_or_else(|| "Guard Thread & Process Integrity: отсутствует хеш набора потоков".to_string())?,
            "thread-set",
        )?;
        let thread_origin_set_sha256 = validate_thread_process_digest(
            fields
                .next()
                .ok_or_else(|| "Guard Thread & Process Integrity: отсутствует хеш набора источников".to_string())?,
            "origin-set",
        )?;
        let retired_thread_count = fields
            .next()
            .ok_or_else(|| "Guard Thread & Process Integrity: отсутствует число завершённых потоков".to_string())?
            .parse::<u64>()
            .map_err(|_| "Проверка потоков Guard получила некорректное число завершённых потоков".to_string())?;
        let suspicious_thread_count = fields
            .next()
            .ok_or_else(|| "Guard Thread & Process Integrity: отсутствует число подозрительных потоков".to_string())?
            .parse::<u32>()
            .map_err(|_| "Проверка потоков Guard получила некорректное число подозрительных потоков".to_string())?;
        let integrity_check_count = fields
            .next()
            .ok_or_else(|| "Guard Thread & Process Integrity: отсутствует счётчик проверок".to_string())?
            .parse::<u64>()
            .map_err(|_| "Проверка потоков Guard получила некорректное число проверок".to_string())?;
        if fields.next().is_some() {
            return Err("Некорректные данные проверки целостности потоков и процессов Guard".to_string());
        }
        if suspicious_thread_count != 0 {
            return Err(format!(
                "Guard: проверка потоков и процессов выявила подозрительные потоки: {suspicious_thread_count}"
            ));
        }
        Ok(crate::WindowsThreadProcessIntegrityReport {
            version: crate::GUARD_THREAD_PROCESS_INTEGRITY_VERSION,
            active: true,
            healthy: true,
            baseline_thread_count: event.size_of_image,
            current_thread_count: event.flags,
            new_thread_count: event.base_address,
            retired_thread_count,
            suspicious_thread_count,
            baseline_process_count: 0,
            current_process_count: 0,
            descendant_process_count: 0,
            descendant_process_peak: 0,
            process_transition_count: 0,
            integrity_check_count,
            violation_count: 0,
            job_bound: false,
            breakaway_allowed: true,
            thread_set_sha256,
            thread_origin_set_sha256,
            process_tree_sha256: String::new(),
            last_violation: String::new(),
        })
    }

    fn debug_instrumentation_report_from_event(
        event: &ParsedEvent,
    ) -> Result<crate::WindowsDebugInstrumentationReport, String> {
        let state_sha256 = event.path.to_string_lossy().to_string();
        if state_sha256.len() != 64 || !state_sha256.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("Некорректная контрольная сумма состояния защиты от отладки и инструментирования Guard".to_string());
        }
        let debugger_present = event.flags & 0x01 != 0;
        let remote_debugger_present = event.flags & 0x02 != 0;
        let debug_port_present = event.flags & 0x04 != 0;
        let debug_object_present = event.flags & 0x08 != 0;
        let debug_flags_no_debug_inherit = event.flags & 0x10 != 0;
        if debugger_present
            || remote_debugger_present
            || debug_port_present
            || debug_object_present
            || !debug_flags_no_debug_inherit
        {
            return Err(format!(
                "Guard: обнаружены признаки отладки: flags=0x{:X}",
                event.flags
            ));
        }
        Ok(crate::WindowsDebugInstrumentationReport {
            version: crate::GUARD_DEBUG_INSTRUMENTATION_VERSION,
            active: true,
            healthy: true,
            attach_mechanism_disabled: true,
            debugger_present,
            remote_debugger_present,
            debug_port_present,
            debug_object_present,
            debug_flags_no_debug_inherit,
            blocked_startup_instrumentation_count: 0,
            integrity_check_count: event.base_address,
            violation_count: 0,
            state_sha256: state_sha256.to_ascii_lowercase(),
            last_violation: String::new(),
        })
    }

    fn jvm_aware_report_from_event(
        event: &ParsedEvent,
    ) -> Result<crate::WindowsJvmAwareProtectionReport, String> {
        let payload = event.path.to_string_lossy();
        let mut fields = payload.split('|');
        let jvm_path_sha256 = validate_jvm_aware_digest(
            fields
                .next()
                .ok_or_else(|| "Guard JVM-Aware Protection: отсутствует хеш пути JVM".to_string())?,
            "jvm-path",
        )?;
        let state_sha256 = validate_jvm_aware_digest(
            fields
                .next()
                .ok_or_else(|| "Guard JVM-Aware Protection: отсутствует хеш состояния".to_string())?,
            "state",
        )?;
        let integrity_check_count = fields
            .next()
            .ok_or_else(|| "Guard JVM-Aware Protection: отсутствует число проверок целостности".to_string())?
            .parse::<u64>()
            .map_err(|_| "Защита JVM в Guard получила некорректное число проверок целостности".to_string())?;
        let baseline_private_executable_region_count = fields
            .next()
            .ok_or_else(|| "Guard JVM-Aware Protection: отсутствует базовое число закрытых исполняемых областей".to_string())?
            .parse::<u32>()
            .map_err(|_| "Защита JVM в Guard получила некорректное исходное число частных исполняемых областей".to_string())?;
        let foreign_executable_transition_count = fields
            .next()
            .ok_or_else(|| "Guard JVM-Aware Protection: отсутствует число сторонних переходов".to_string())?
            .parse::<u64>()
            .map_err(|_| "Защита JVM в Guard получила некорректное число посторонних переходов".to_string())?;
        let unknown_executable_transition_count = fields
            .next()
            .ok_or_else(|| "Guard JVM-Aware Protection: отсутствует число неизвестных переходов".to_string())?
            .parse::<u64>()
            .map_err(|_| "Защита JVM в Guard получила некорректное число неизвестных переходов".to_string())?;
        if fields.next().is_some() {
            return Err("Некорректные данные защиты Guard с учётом JVM".to_string());
        }
        let java_major = event.flags;
        let certified_major = crate::GUARD_CERTIFIED_JAVA_MAJORS.contains(&java_major);
        if !certified_major {
            return Err(format!(
                "Guard JVM-Aware Protection: обнаружена неподдерживаемая основная версия Java {java_major}"
            ));
        }
        if event.size_of_image == 0 {
            return Err("Защита Guard с учётом JVM сообщила нулевой размер образа jvm.dll".to_string());
        }
        if foreign_executable_transition_count != 0 || unknown_executable_transition_count != 0 {
            return Err(format!(
                "Guard: обнаружены недоверенные переходы к исполняемому коду: foreign={foreign_executable_transition_count}, unknown={unknown_executable_transition_count}"
            ));
        }
        Ok(crate::WindowsJvmAwareProtectionReport {
            version: crate::GUARD_JVM_AWARE_PROTECTION_VERSION,
            active: true,
            healthy: true,
            java_major,
            certified_major,
            jvm_module_size: event.size_of_image,
            baseline_private_executable_region_count,
            jit_transition_count: event.base_address,
            foreign_executable_transition_count,
            unknown_executable_transition_count,
            integrity_check_count,
            violation_count: 0,
            jvm_path_sha256,
            state_sha256,
            last_violation: String::new(),
        })
    }

    fn validate_jvm_aware_digest(value: &str, label: &str) -> Result<String, String> {
        if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(format!(
                "Guard: некорректная контрольная сумма {label}"
            ));
        }
        Ok(value.to_ascii_lowercase())
    }

    fn validate_thread_process_digest(value: &str, label: &str) -> Result<String, String> {
        if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(format!(
                "Guard: некорректная контрольная сумма {label} для процессов и потоков"
            ));
        }
        Ok(value.to_ascii_lowercase())
    }

    fn validate_memory_digest(value: &str, label: &str) -> Result<String, String> {
        if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(format!("Некорректная контрольная сумма {label} в контроле целостности памяти Guard"));
        }
        Ok(value.to_ascii_lowercase())
    }

    fn parse_event_packet(
        packet: &[u8; MODULE_EVENT_PACKET_LEN],
        secret: &[u8; 32],
        expected_pid: u32,
        expected_sequence: u64,
    ) -> Result<ParsedEvent, String> {
        if &packet[..8] != MODULE_EVENT_MAGIC {
            return Err("Не совпадает сигнатура события Module Guard".to_string());
        }
        let protocol = u32::from_le_bytes(packet[8..12].try_into().expect("получить пакет фиксированной длины"));
        let pid = u32::from_le_bytes(packet[12..16].try_into().expect("получить пакет фиксированной длины"));
        let sequence = u64::from_le_bytes(packet[16..24].try_into().expect("получить пакет фиксированной длины"));
        if protocol != SENSOR_PROTOCOL_VERSION || pid != expected_pid {
            return Err("Не совпадает протокол или PID события Module Guard".to_string());
        }
        if sequence != expected_sequence {
            return Err(format!(
                "Module Guard: нарушение последовательности событий; ожидалось {expected_sequence}, получено {sequence}"
            ));
        }
        let mut mac = HmacSha256::new_from_slice(secret)
            .map_err(|_| "Ошибка инициализации HMAC события Module Guard".to_string())?;
        mac.update(MODULE_EVENT_DOMAIN);
        mac.update(&packet[..MODULE_EVENT_PREFIX_LEN]);
        let expected = mac.finalize().into_bytes();
        if !bool::from(expected[..].ct_eq(&packet[MODULE_EVENT_PREFIX_LEN..])) {
            return Err("Не совпадает HMAC события Module Guard".to_string());
        }

        if packet[46] != 0 || packet[47] != 0 {
            return Err("Зарезервированные байты события Module Guard должны быть нулевыми".to_string());
        }
        let reason = u32::from_le_bytes(packet[24..28].try_into().expect("получить пакет фиксированной длины"));
        let flags = u32::from_le_bytes(packet[28..32].try_into().expect("получить пакет фиксированной длины"));
        let base_address = u64::from_le_bytes(packet[32..40].try_into().expect("получить пакет фиксированной длины"));
        let size_of_image = u32::from_le_bytes(packet[40..44].try_into().expect("получить пакет фиксированной длины"));
        let path_len = u16::from_le_bytes(packet[44..46].try_into().expect("получить пакет фиксированной длины")) as usize;
        if path_len > MODULE_PATH_WCHARS {
            return Err("Длина пути события Module Guard превышает ограничение протокола".to_string());
        }
        let mut wide = Vec::with_capacity(path_len);
        for index in 0..path_len {
            let offset = 48 + index * 2;
            wide.push(u16::from_le_bytes(
                packet[offset..offset + 2].try_into().expect("получить пакет фиксированной длины"),
            ));
        }
        let path = if wide.is_empty() {
            PathBuf::new()
        } else {
            PathBuf::from(OsString::from_wide(&wide))
        };
        Ok(ParsedEvent {
            sequence,
            reason,
            flags,
            base_address,
            size_of_image,
            path,
        })
    }

    fn reconcile_snapshot(
        pid: u32,
        expected: &mut HashMap<u64, String>,
        pending_unloads: &mut HashMap<u64, Instant>,
        policy: &WindowsModuleGuardPolicy,
        state: &Arc<Mutex<WindowsModuleGuardReport>>,
    ) -> Result<(), String> {
        // ToolHelp и LdrRegisterDllNotification не создают единый
        // атомарный снимок. Новая DLL может появиться в ToolHelp
        // до доставки уведомления загрузчика обработчику. Проверяйте
        // такую DLL независимо, не игнорируя расхождение и не
        // доверяя непроверенному пути. Удалённые модули или
        // изменённые пути всё равно приводят к отказу.
        let observed = module_snapshot(pid)?;
        let observed_map = observed
            .iter()
            .map(|module| (module.base_address, module.normalized_path.as_str()))
            .collect::<HashMap<_, _>>();
        for (base, expected_path) in expected.iter() {
            let Some(observed_path) = observed_map.get(base) else {
                let first_missing = pending_unloads.entry(*base).or_insert_with(Instant::now);
                if first_missing.elapsed() >= UNLOAD_EVENT_GRACE {
                    return Err(format!(
                        "Module Guard: во внешнем снимке отсутствует модуль с адресом 0x{base:X}; за отведённое время не получено подтверждение выгрузки"
                    ));
                }
                continue;
            };
            pending_unloads.remove(base);
            if !observed_path.eq_ignore_ascii_case(expected_path) {
                return Err(format!(
                    "Module Guard: путь модуля по адресу 0x{base:X} изменился; ожидалось {expected_path}, обнаружено {observed_path}"
                ));
            }
        }

        let mut authenticated_new = Vec::new();
        for module in &observed {
            if expected.contains_key(&module.base_address) {
                continue;
            }
            // Неожиданный модуль допускается в измеряемое множество лишь после
            // тех же проверок канонического пути, корня доверия/Authenticode
            // и SHA-256, что применяются к подписанному событию Sensor.
            // Отсутствующий файл, недоверенная DLL или подмена пути критичны.
            let (normalized, _sha256) = policy
                .validate_loaded_module(&module.path)
                .map_err(|err| format!(
                    "Module Guard: изменение внешнего снимка; неизвестный модуль по адресу 0x{:X} не прошёл независимую проверку доверия: {err}",
                    module.base_address
                ))?;
            if !normalized.eq_ignore_ascii_case(&module.normalized_path) {
                return Err(format!(
                    "Module Guard: канонический путь внешнего снимка изменился по базовому адресу 0x{:X}",
                    module.base_address
                ));
            }
            authenticated_new.push((module.base_address, normalized));
        }
        for (base, normalized) in authenticated_new {
            expected.insert(base, normalized);
        }
        // В пределах ограниченного окна ожидания уведомления о выгрузке ожидаемый набор содержит и отсутствующие
        // базовые адреса. Они остаются обязательными до аутентифицированного уведомления; не делайте вывод о
        // выгрузке только по ToolHelp.
        if expected.len().saturating_sub(pending_unloads.len()) != observed_map.len() {
            return Err(format!(
                "Module Guard: число модулей во внешнем снимке не совпадает; ожидалось {} активных, обнаружено {}",
                expected.len().saturating_sub(pending_unloads.len()), observed_map.len()
            ));
        }
        let set_hash = module_set_sha256(&observed);
        update_counter(state, |report| {
            report.current_module_count = observed.len().min(u32::MAX as usize) as u32;
            report.module_set_sha256 = set_hash;
        });
        Ok(())
    }

    fn module_snapshot(pid: u32) -> Result<Vec<LoadedModule>, String> {
        // Microsoft считает ERROR_BAD_LENGTH (24) временной ошибкой, если модули загружаются или выгружаются во
        // время получения снимка ToolHelp. Повторяйте только этот случай и строго ограниченное число раз; любая
        // другая или постоянная ошибка должна вызывать отказ, а не доверие неполному списку модулей.
        const MAX_BAD_LENGTH_ATTEMPTS: usize = 12;
        let snapshot = {
            let mut handle = INVALID_HANDLE_VALUE;
            for attempt in 0..MAX_BAD_LENGTH_ATTEMPTS {
                handle = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) };
                if handle != INVALID_HANDLE_VALUE {
                    break;
                }
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() != Some(24) || attempt + 1 == MAX_BAD_LENGTH_ATTEMPTS {
                    return Err(format!("Не удалось создать снимок Module Guard для PID {pid}: {error}"));
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            OwnedHandle(handle)
        };
        let mut entry = MODULEENTRY32W {
            dwSize: size_of::<MODULEENTRY32W>() as u32,
            ..Default::default()
        };
        if unsafe { Module32FirstW(snapshot.raw(), &mut entry) } == 0 {
            return Err(format!(
                "Module Guard: не удалось перечислить модули процесса PID {pid}: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut modules = Vec::new();
        loop {
            let path = wide_z_to_path(&entry.szExePath).ok_or_else(|| {
                format!("Module Guard обнаружил модуль без пути в процессе PID {pid}")
            })?;
            let normalized_path = normalize_path(&canonical_or_absolute(&path)?);
            modules.push(LoadedModule {
                base_address: entry.modBaseAddr as usize as u64,
                size_of_image: entry.modBaseSize,
                path,
                normalized_path,
            });
            if unsafe { Module32NextW(snapshot.raw(), &mut entry) } == 0 {
                break;
            }
        }
        Ok(modules)
    }

    fn module_set_sha256(modules: &[LoadedModule]) -> String {
        let mut records = modules
            .iter()
            .map(|module| {
                format!(
                    "{:016x}\0{}\0{}\0{}",
                    module.base_address,
                    module.size_of_image,
                    module.normalized_path,
                    module.path.to_string_lossy()
                )
            })
            .collect::<Vec<_>>();
        records.sort_unstable();
        let mut digest = Sha256::new();
        digest.update(b"Launcher Module Guard module-set v1\0");
        for record in records {
            digest.update((record.len() as u32).to_le_bytes());
            digest.update(record.as_bytes());
        }
        hex::encode(digest.finalize())
    }

    fn advance_continuous_event_chain(previous: [u8; 32], packet: &[u8]) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(b"Launcher Continuous Guard sensor-event-chain v1\0");
        digest.update(previous);
        digest.update((packet.len() as u32).to_le_bytes());
        digest.update(packet);
        let output = digest.finalize();
        let mut next = [0u8; 32];
        next.copy_from_slice(&output);
        next
    }

    fn continuous_digest_from_event(event: &ParsedEvent) -> Result<String, String> {
        let digest = event.path.to_string_lossy().to_string();
        if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("Continuous Guard получил некорректную контрольную сумму цепочки событий".to_string());
        }
        Ok(digest.to_ascii_lowercase())
    }

    async fn write_continuous_guard_ack(
        server: &mut NamedPipeServer,
        secret: &[u8; 32],
        pid: u32,
        guard_sequence: u64,
        sensor_sequence: u64,
        event_chain: [u8; 32],
    ) -> Result<(), String> {
        let mut packet = [0u8; CONTINUOUS_GUARD_ACK_PACKET_LEN];
        packet[..8].copy_from_slice(CONTINUOUS_GUARD_ACK_MAGIC);
        packet[8..12].copy_from_slice(&CONTINUOUS_GUARD_VERSION.to_le_bytes());
        packet[12..16].copy_from_slice(&pid.to_le_bytes());
        packet[16..24].copy_from_slice(&guard_sequence.to_le_bytes());
        packet[24..32].copy_from_slice(&sensor_sequence.to_le_bytes());
        packet[32..64].copy_from_slice(&event_chain);
        let mut mac = HmacSha256::new_from_slice(secret)
            .map_err(|_| "Ошибка инициализации HMAC подтверждения непрерывного контроля Guard".to_string())?;
        mac.update(CONTINUOUS_GUARD_ACK_DOMAIN);
        mac.update(&packet[..CONTINUOUS_GUARD_ACK_PREFIX_LEN]);
        packet[CONTINUOUS_GUARD_ACK_PREFIX_LEN..]
            .copy_from_slice(&mac.finalize().into_bytes());
        server
            .write_all(&packet)
            .await
            .map_err(|err| format!("Ошибка записи подтверждения непрерывного контроля Guard: {err}"))?;
        server
            .flush()
            .await
            .map_err(|err| format!("Ошибка сброса буфера подтверждения непрерывного контроля Guard: {err}"))?;
        packet.zeroize();
        Ok(())
    }

    fn advance_event_chain(previous: [u8; 32], packet: &[u8], module_hash: &str) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(b"Launcher Module Guard event-chain v1\0");
        digest.update(previous);
        digest.update(packet);
        digest.update((module_hash.len() as u32).to_le_bytes());
        digest.update(module_hash.as_bytes());
        let output = digest.finalize();
        let mut next = [0u8; 32];
        next.copy_from_slice(&output);
        next
    }

    fn fail_closed(
        state: &Arc<Mutex<WindowsModuleGuardReport>>,
        pid: u32,
        reason: &str,
        dropped: u64,
    ) {
        update_counter(state, |report| {
            report.active = false;
            report.healthy = false;
            report.violation_count = report.violation_count.saturating_add(1);
            report.dropped_event_count = report.dropped_event_count.saturating_add(dropped);
            report.last_violation = reason.to_string();
            if reason.contains("Hook Engine") {
                report.hook_engine.active = false;
                report.hook_engine.healthy = false;
                report.hook_engine.violation_count = report.hook_engine.violation_count.saturating_add(1);
                report.hook_engine.last_violation = reason.to_string();
            }
            if reason.contains("Memory Integrity") {
                report.memory_integrity.active = false;
                report.memory_integrity.healthy = false;
                report.memory_integrity.violation_count = report.memory_integrity.violation_count.saturating_add(1);
                report.memory_integrity.last_violation = reason.to_string();
            }
            if reason.contains("Thread & Process Integrity") {
                report.thread_process_integrity.active = false;
                report.thread_process_integrity.healthy = false;
                report.thread_process_integrity.violation_count = report
                    .thread_process_integrity
                    .violation_count
                    .saturating_add(1);
                report.thread_process_integrity.last_violation = reason.to_string();
            }
            if reason.contains("Debug & Instrumentation Guard") {
                report.debug_instrumentation.active = false;
                report.debug_instrumentation.healthy = false;
                report.debug_instrumentation.violation_count = report
                    .debug_instrumentation
                    .violation_count
                    .saturating_add(1);
                report.debug_instrumentation.last_violation = reason.to_string();
            }
            if reason.contains("JVM-Aware Protection") {
                report.jvm_aware.active = false;
                report.jvm_aware.healthy = false;
                report.jvm_aware.violation_count = report.jvm_aware.violation_count.saturating_add(1);
                report.jvm_aware.last_violation = reason.to_string();
            }
            report.continuous_guard.active = false;
            report.continuous_guard.healthy = false;
            report.continuous_guard.violation_count = report
                .continuous_guard
                .violation_count
                .saturating_add(1);
            report.continuous_guard.last_violation = reason.to_string();
        });
        terminate_runtime(pid);
    }

    fn debug_aware_stream_failure(pid: u32, default_reason: &str) -> String {
        // Проверяйте процесс из внешнего Guard. Это работает
        // даже при остановке отладчиком всех потоков Sensor/JVM.
        // Невозможность получить решение по отладчику не смягчает
        // первоначальный строгий отказ из потока.
        let handle = OwnedHandle(unsafe {
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
        });
        if handle.raw().is_null() {
            return default_reason.to_string();
        }
        let mut debugged = 0i32;
        let success = unsafe { CheckRemoteDebuggerPresent(handle.raw(), &mut debugged) };
        if success != 0 && debugged != 0 {
            "Debug & Instrumentation Guard: обнаружен подключённый отладчик; поток данных датчика прерван".to_string()
        } else {
            default_reason.to_string()
        }
    }

    fn mark_stopped(state: &Arc<Mutex<WindowsModuleGuardReport>>) {
        update_counter(state, |report| {
            report.active = false;
            report.hook_engine.active = false;
            report.memory_integrity.active = false;
            report.thread_process_integrity.active = false;
            report.debug_instrumentation.active = false;
            report.jvm_aware.active = false;
            report.continuous_guard.active = false;
        });
    }

    fn update_counter(
        state: &Arc<Mutex<WindowsModuleGuardReport>>,
        update: impl FnOnce(&mut WindowsModuleGuardReport),
    ) {
        match state.lock() {
            Ok(mut report) => update(&mut report),
            Err(poisoned) => update(&mut poisoned.into_inner()),
        }
    }

    fn lock_report(state: &Arc<Mutex<WindowsModuleGuardReport>>) -> WindowsModuleGuardReport {
        match state.lock() {
            Ok(report) => report.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    fn process_alive(pid: u32) -> bool {
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return false;
        }
        let handle = OwnedHandle(handle);
        let mut exit_code = 0u32;
        unsafe { GetExitCodeProcess(handle.raw(), &mut exit_code) != 0 && exit_code == STILL_ACTIVE_EXIT_CODE }
    }

    fn terminate_runtime(pid: u32) {
        let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
        if handle.is_null() {
            return;
        }
        let handle = OwnedHandle(handle);
        unsafe {
            let _ = TerminateProcess(handle.raw(), 0xE3);
        }
    }

    fn sha256_file(path: &Path) -> Result<String, String> {
        let file = File::open(path)
            .map_err(|err| format!("Модуль защиты Guard: не удалось открыть {} для вычисления хеша: {err}", path.display()))?;
        let mut reader = BufReader::with_capacity(128 * 1024, file);
        let mut digest = Sha256::new();
        let mut buffer = [0u8; 128 * 1024];
        loop {
            let read = reader
                .read(&mut buffer)
                .map_err(|err| format!("Модуль защиты Guard: не удалось вычислить хеш {}: {err}", path.display()))?;
            if read == 0 {
                break;
            }
            digest.update(&buffer[..read]);
        }
        Ok(hex::encode(digest.finalize()))
    }

    fn resolve_program_path(program: &std::ffi::OsStr, current_dir: &Path) -> PathBuf {
        let candidate = PathBuf::from(program);
        if candidate.is_absolute() {
            return candidate;
        }
        if candidate.components().count() > 1 {
            return current_dir.join(candidate);
        }
        if let Some(path) = std::env::var_os("PATH") {
            for directory in std::env::split_paths(&path) {
                let joined = directory.join(&candidate);
                if joined.is_file() {
                    return joined;
                }
            }
        }
        current_dir.join(candidate)
    }

    fn canonical_or_absolute(path: &Path) -> Result<PathBuf, String> {
        let loader_path = resolve_loader_path(path);
        if let Ok(canonical) = std::fs::canonicalize(&loader_path) {
            return Ok(canonical);
        }
        if loader_path.is_absolute() {
            return Ok(loader_path);
        }
        std::env::current_dir()
            .map(|current| current.join(&loader_path))
            .map_err(|err| format!("Модуль защиты Guard: не удалось определить путь {}: {err}", path.display()))
    }

    fn resolve_loader_path(path: &Path) -> PathBuf {
        let value = path.to_string_lossy();
        if let Some(stripped) = value.strip_prefix(r"\??\") {
            return PathBuf::from(stripped);
        }
        if let Some(stripped) = value.strip_prefix(r"\SystemRoot\") {
            if let Some(system_root) = std::env::var_os("SystemRoot").or_else(|| std::env::var_os("WINDIR")) {
                return PathBuf::from(system_root).join(stripped);
            }
        }
        path.to_path_buf()
    }

    fn normalize_path(path: &Path) -> String {
        let mut value = path.to_string_lossy().replace('/', "\\");
        if let Some(stripped) = value.strip_prefix(r"\\?\UNC\") {
            value = format!(r"\\{stripped}");
        } else if let Some(stripped) = value.strip_prefix(r"\\?\") {
            value = stripped.to_string();
        }
        value.trim_end_matches('\\').to_ascii_lowercase()
    }

    fn path_within(path: &str, root: &str) -> bool {
        if path.eq_ignore_ascii_case(root) {
            return true;
        }
        path.strip_prefix(root)
            .is_some_and(|suffix| suffix.starts_with('\\'))
    }

    fn wide_z_to_path(value: &[u16]) -> Option<PathBuf> {
        let len = value.iter().position(|ch| *ch == 0).unwrap_or(value.len());
        if len == 0 {
            None
        } else {
            Some(PathBuf::from(OsString::from_wide(&value[..len])))
        }
    }

    fn now_unix_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
            .unwrap_or(0)
    }
}

#[cfg(windows)]
pub use imp::{arm_module_guard, policy_for_command, WindowsModuleGuardPolicy};

#[cfg(not(windows))]
#[derive(Clone, Debug, Default)]
pub struct WindowsModuleGuardPolicy;
