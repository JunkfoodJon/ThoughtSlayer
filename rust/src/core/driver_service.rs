//! Kernel-driver service lifecycle for `ts_wfp.sys` (WFP_KERNEL_PLAN.md §5.1).
//!
//! Installs / starts / stops / removes the WFP callout driver as a Windows
//! **kernel service** via raw `advapi32` SCM FFI (house style: zero new crates,
//! matches `firewall.rs`/`process_resolver.rs`). The app already runs elevated
//! (bin manifest requires Administrator), which the SCM calls need.
//!
//! **Opt-in by construction:** loading only ever happens when a `ts_wfp.sys`
//! sits next to the executable — shipping/copying that signed file *is* the
//! user's opt-in. With no `.sys` present this module reports `NotPresent` and
//! changes nothing, so the air-gapped single-exe default is preserved. On exit
//! the app stops+removes the service (WFP_KERNEL_PLAN.md §10.5) so no kernel
//! filters linger.
//!
//! The SCM/Start calls themselves need a real signed driver + admin, so they
//! are integration-tested in Phase B on the WDK VM; the **pure** helpers
//! (path resolution, error interpretation, outcome mapping) are unit-tested
//! here and run on any platform.

use std::path::{Path, PathBuf};

use crate::core::ioctl::KernelMode;

/// Service (driver) key name registered with the SCM.
pub const SERVICE_NAME: &str = "ThoughtSlayerWfp";
/// The driver file expected next to the executable.
pub const SYS_FILE_NAME: &str = "ts_wfp.sys";
/// Config file (in the data dir) that presets the kernel driver posture.
pub const MODE_CONFIG_FILE: &str = "kernel_mode.json";
/// Fail-open watchdog default (ms) if the config omits/garbles it.
pub const DEFAULT_TIMEOUT_MS: u32 = 4000;

/// Result of an [`ensure_loaded`] attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadOutcome {
    /// The service was created (if needed) and is now running.
    Loaded,
    /// The service was already installed and running — nothing to do.
    AlreadyRunning,
    /// No `ts_wfp.sys` beside the exe — feature not opted into; no-op.
    NotPresent,
    /// The SCM/start sequence failed (message is human-readable).
    Failed(String),
}

impl LoadOutcome {
    /// Whether the driver is running after this attempt (Loaded / AlreadyRunning).
    pub fn is_running(&self) -> bool {
        matches!(self, LoadOutcome::Loaded | LoadOutcome::AlreadyRunning)
    }

    /// A one-line status suitable for the alert panel.
    pub fn banner(&self) -> String {
        match self {
            LoadOutcome::Loaded => "WFP kernel driver loaded (ts_wfp.sys)".to_string(),
            LoadOutcome::AlreadyRunning => "WFP kernel driver already running".to_string(),
            LoadOutcome::NotPresent => "WFP kernel driver not installed (no ts_wfp.sys beside exe)".to_string(),
            LoadOutcome::Failed(m) => format!("WFP kernel driver load failed: {m}"),
        }
    }
}

// ── Pure helpers (unit-tested) ──────────────────────────────────────

/// The `.sys` path beside a given executable path.
pub fn sys_path_beside(exe: &Path, sys_name: &str) -> PathBuf {
    exe.parent().unwrap_or_else(|| Path::new(".")).join(sys_name)
}

/// The `.sys` path beside the *current* executable, if that can be resolved.
pub fn sys_path_next_to_exe(sys_name: &str) -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    Some(sys_path_beside(&exe, sys_name))
}

/// Map a Win32 error from `StartServiceW`/`CreateServiceW` to (already_running,
/// message). `already_running` distinguishes the benign "someone beat us to it"
/// case from a real failure.
pub fn interpret_start_error(code: u32) -> (bool, String) {
    match code {
        0 => (false, "OK".to_string()),
        ERROR_SERVICE_ALREADY_RUNNING => (true, "already running".to_string()),
        ERROR_ACCESS_DENIED => (false, "access denied — run as Administrator".to_string()),
        ERROR_SERVICE_EXISTS => (false, "service already installed".to_string()),
        ERROR_BAD_EXE_FORMAT | ERROR_INVALID_IMAGE_HASH => {
            (false, "driver signature/format rejected — test-signing off, Secure Boot on, or unsigned .sys".to_string())
        }
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => (false, "driver file not found".to_string()),
        other => (false, format!("Win32 error {other}")),
    }
}

// ── Kernel-mode config (data/kernel_mode.json) ──────────────────────

/// Parse the posture config JSON into `(mode, timeout_ms)`. Pure — tolerant of
/// missing/garbled fields, and clamps the watchdog to a sane range. A malformed
/// file yields the safe default (Observe/stealth), never enforcement.
pub fn parse_kernel_config(json: &str) -> (KernelMode, u32) {
    let v: serde_json::Value = serde_json::from_str(json).unwrap_or(serde_json::Value::Null);
    let mode = v
        .get("mode")
        .and_then(|m| m.as_str())
        .map(KernelMode::from_config_name)
        .unwrap_or(KernelMode::Observe);
    let timeout = v
        .get("timeout_ms")
        .and_then(|t| t.as_u64())
        .unwrap_or(DEFAULT_TIMEOUT_MS as u64)
        .clamp(500, 60_000) as u32;
    (mode, timeout)
}

/// The JSON template written when no config exists yet.
fn mode_config_template() -> String {
    format!(
        "{{\n  \"_comment\": \"WFP kernel driver posture. mode: 'observe' (stealth default \u{2014} \
records what it WOULD block but never blocks, so the monitor stays invisible), 'enforce' (blocks \
known-bad inline), or 'bypass' (driver loaded but inert). timeout_ms: fail-open watchdog (500\u{2013}60000). \
Takes effect only when ts_wfp.sys is loaded.\",\n  \"mode\": \"{}\",\n  \"timeout_ms\": {}\n}}\n",
        KernelMode::Observe.config_name(),
        DEFAULT_TIMEOUT_MS
    )
}

/// Load the kernel posture from `<data_dir>/kernel_mode.json`, writing a
/// commented template (Observe default) if it doesn't exist yet.
pub fn load_kernel_config(data_dir: &Path) -> (KernelMode, u32) {
    let path = data_dir.join(MODE_CONFIG_FILE);
    match std::fs::read_to_string(&path) {
        Ok(text) => parse_kernel_config(&text),
        Err(_) => {
            let _ = std::fs::write(&path, mode_config_template());
            (KernelMode::Observe, DEFAULT_TIMEOUT_MS)
        }
    }
}

// A few SCM/Win32 error codes we interpret specifically.
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_PATH_NOT_FOUND: u32 = 3;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_BAD_EXE_FORMAT: u32 = 193;
const ERROR_SERVICE_ALREADY_RUNNING: u32 = 1056;
const ERROR_SERVICE_EXISTS: u32 = 1073;
const ERROR_INVALID_IMAGE_HASH: u32 = 577;

// ── Public lifecycle API ────────────────────────────────────────────

/// Ensure the driver is installed and running, loading it from the `.sys`
/// beside the exe. No-op (`NotPresent`) when that file is absent.
#[cfg(windows)]
pub fn ensure_loaded() -> LoadOutcome {
    let Some(sys) = sys_path_next_to_exe(SYS_FILE_NAME) else {
        return LoadOutcome::Failed("cannot resolve executable path".to_string());
    };
    if !sys.is_file() {
        return LoadOutcome::NotPresent;
    }
    win::ensure_loaded(SERVICE_NAME, &sys)
}

/// Stop and delete the driver service. Best-effort; safe to call when the
/// driver was never loaded.
#[cfg(windows)]
pub fn unload() -> bool {
    win::unload(SERVICE_NAME)
}

#[cfg(not(windows))]
pub fn ensure_loaded() -> LoadOutcome {
    LoadOutcome::NotPresent
}

#[cfg(not(windows))]
pub fn unload() -> bool {
    false
}

// ── Windows SCM FFI ─────────────────────────────────────────────────

#[cfg(windows)]
mod win {
    use super::{interpret_start_error, LoadOutcome};
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    type ScHandleRaw = isize;

    const SC_MANAGER_ALL_ACCESS: u32 = 0x000F_003F;
    const SERVICE_ALL_ACCESS: u32 = 0x000F_01FF;
    const SERVICE_KERNEL_DRIVER: u32 = 0x0000_0001;
    const SERVICE_DEMAND_START: u32 = 0x0000_0003;
    const SERVICE_ERROR_NORMAL: u32 = 0x0000_0001;
    const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;

    #[repr(C)]
    #[derive(Default)]
    struct ServiceStatus {
        service_type: u32,
        current_state: u32,
        controls_accepted: u32,
        win32_exit_code: u32,
        service_specific_exit_code: u32,
        check_point: u32,
        wait_hint: u32,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenSCManagerW(machine: *const u16, database: *const u16, access: u32) -> ScHandleRaw;
        fn CreateServiceW(
            scm: ScHandleRaw, name: *const u16, display: *const u16, access: u32,
            service_type: u32, start_type: u32, error_control: u32, binary_path: *const u16,
            group: *const u16, tag_id: *mut u32, dependencies: *const u16,
            username: *const u16, password: *const u16,
        ) -> ScHandleRaw;
        fn OpenServiceW(scm: ScHandleRaw, name: *const u16, access: u32) -> ScHandleRaw;
        fn StartServiceW(service: ScHandleRaw, argc: u32, argv: *const *const u16) -> i32;
        fn ControlService(service: ScHandleRaw, control: u32, status: *mut ServiceStatus) -> i32;
        fn DeleteService(service: ScHandleRaw) -> i32;
        fn CloseServiceHandle(handle: ScHandleRaw) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetLastError() -> u32;
    }

    /// RAII wrapper so every early-return path closes its SCM handle.
    struct ScHandle(ScHandleRaw);
    impl Drop for ScHandle {
        fn drop(&mut self) {
            if self.0 != 0 {
                unsafe { CloseServiceHandle(self.0) };
            }
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    pub(super) fn ensure_loaded(service_name: &str, sys: &Path) -> LoadOutcome {
        let name_w = wide(service_name);
        let bin_w: Vec<u16> = OsStr::new(sys).encode_wide().chain(std::iter::once(0)).collect();

        let scm = ScHandle(unsafe {
            OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS)
        });
        if scm.0 == 0 {
            let (_, msg) = interpret_start_error(unsafe { GetLastError() });
            return LoadOutcome::Failed(format!("OpenSCManager: {msg}"));
        }

        // Try to create the service; if it already exists, open it instead.
        let mut service = ScHandle(unsafe {
            CreateServiceW(
                scm.0, name_w.as_ptr(), name_w.as_ptr(), SERVICE_ALL_ACCESS,
                SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                bin_w.as_ptr(), std::ptr::null(), std::ptr::null_mut(),
                std::ptr::null(), std::ptr::null(), std::ptr::null(),
            )
        });
        if service.0 == 0 {
            // Likely ERROR_SERVICE_EXISTS — open the existing service.
            service = ScHandle(unsafe {
                OpenServiceW(scm.0, name_w.as_ptr(), SERVICE_ALL_ACCESS)
            });
            if service.0 == 0 {
                let (_, msg) = interpret_start_error(unsafe { GetLastError() });
                return LoadOutcome::Failed(format!("Create/OpenService: {msg}"));
            }
        }

        // Start it.
        let ok = unsafe { StartServiceW(service.0, 0, std::ptr::null()) };
        if ok != 0 {
            return LoadOutcome::Loaded;
        }
        let (already_running, msg) = interpret_start_error(unsafe { GetLastError() });
        if already_running {
            LoadOutcome::AlreadyRunning
        } else {
            LoadOutcome::Failed(format!("StartService: {msg}"))
        }
    }

    pub(super) fn unload(service_name: &str) -> bool {
        let name_w = wide(service_name);
        let scm = ScHandle(unsafe {
            OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS)
        });
        if scm.0 == 0 {
            return false;
        }
        let service = ScHandle(unsafe { OpenServiceW(scm.0, name_w.as_ptr(), SERVICE_ALL_ACCESS) });
        if service.0 == 0 {
            return true; // not installed ⇒ nothing to unload
        }
        let mut status = ServiceStatus::default();
        // Stop (ignore failure — it may already be stopped), then delete.
        unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) };
        let deleted = unsafe { DeleteService(service.0) };
        deleted != 0
    }
}

// ── Tests (pure helpers) ────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sys_path_beside_uses_exe_directory() {
        let exe = Path::new(r"C:\Apps\ThoughtSlayer\thoughtslayer.exe");
        let p = sys_path_beside(exe, "ts_wfp.sys");
        assert!(p.ends_with("ts_wfp.sys"));
        assert_eq!(p.parent().unwrap(), Path::new(r"C:\Apps\ThoughtSlayer"));
    }

    #[test]
    fn start_error_flags_already_running_as_benign() {
        let (running, _) = interpret_start_error(1056);
        assert!(running, "ERROR_SERVICE_ALREADY_RUNNING is benign");
        let (running, msg) = interpret_start_error(5);
        assert!(!running);
        assert!(msg.to_lowercase().contains("administrator"));
    }

    #[test]
    fn signature_rejection_has_a_useful_message() {
        // ERROR_INVALID_IMAGE_HASH / ERROR_BAD_EXE_FORMAT — the test-signing /
        // Secure Boot failure mode the runbook warns about.
        for code in [193u32, 577] {
            let (_, msg) = interpret_start_error(code);
            assert!(msg.contains("sign"), "code {code} should mention signing: {msg}");
        }
    }

    #[test]
    fn kernel_config_parses_and_defaults_safely() {
        // Explicit enforce + timeout.
        let (m, t) = parse_kernel_config(r#"{"mode":"enforce","timeout_ms":3000}"#);
        assert_eq!(m, KernelMode::Enforce);
        assert_eq!(t, 3000);
        // Missing fields → safe defaults.
        let (m, t) = parse_kernel_config("{}");
        assert_eq!(m, KernelMode::Observe);
        assert_eq!(t, DEFAULT_TIMEOUT_MS);
        // Garbage → Observe, never enforcement.
        assert_eq!(parse_kernel_config("not json").0, KernelMode::Observe);
        // Timeout is clamped to the sane range.
        assert_eq!(parse_kernel_config(r#"{"timeout_ms":10}"#).1, 500);
        assert_eq!(parse_kernel_config(r#"{"timeout_ms":999999}"#).1, 60_000);
    }

    #[test]
    fn load_kernel_config_writes_template_when_absent() {
        let dir = std::env::temp_dir().join("ts_kernel_cfg_test");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join(MODE_CONFIG_FILE);
        let _ = std::fs::remove_file(&path);
        let (m, t) = load_kernel_config(&dir);
        assert_eq!(m, KernelMode::Observe);
        assert_eq!(t, DEFAULT_TIMEOUT_MS);
        assert!(path.is_file(), "a template config should have been written");
        // Re-loading the written template must parse back to the same defaults.
        assert_eq!(load_kernel_config(&dir), (KernelMode::Observe, DEFAULT_TIMEOUT_MS));
    }

    #[test]
    fn outcomes_report_running_state_and_banners() {
        assert!(LoadOutcome::Loaded.is_running());
        assert!(LoadOutcome::AlreadyRunning.is_running());
        assert!(!LoadOutcome::NotPresent.is_running());
        assert!(!LoadOutcome::Failed("x".into()).is_running());
        assert!(LoadOutcome::NotPresent.banner().contains("not installed"));
        assert!(LoadOutcome::Failed("boom".into()).banner().contains("boom"));
    }
}
