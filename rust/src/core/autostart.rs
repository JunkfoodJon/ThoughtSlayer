//! Start with Windows (INTELLIGENCE_BATCH5_PLAN A-4). Opt-in, off by default.
//!
//! A scheduled task starts ThoughtSlayer with Administrator rights when the
//! user signs in, so it watches from the start without a prompt each time.
//!
//! **Only from a protected folder.** A task that runs with highest privileges
//! hands those rights to whatever file sits at its path. If any program could
//! overwrite that file, the task would be a way for it to become
//! Administrator at the next sign-in — so it is made only when this exe is
//! installed where writing needs Administrator already (Program Files).
//!
//! The state shown is what Task Scheduler really holds, read from its own
//! task file, never what was last clicked.
//!
//! The task names the account signed in at this screen. If Windows gave the
//! app its rights with a different account (a standard user typing an
//! administrator's password), there is no task to make: named for that
//! administrator it would not start at your sign-in, and named for you it
//! would have no Administrator rights.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};

use crate::core::identity::{classify_path, system_drive, PathClass};
use crate::utils::proc::quiet_command;

/// The task's name (a root-folder task).
pub const TASK_NAME: &str = "ThoughtSlayer";

/// What Task Scheduler holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum State {
    /// Not read yet, or not readable (no Administrator).
    #[default]
    Unknown,
    Off,
    /// The task starts this exe.
    On,
    /// The task exists but is disabled in Task Scheduler.
    Disabled,
    /// The task starts some other file (the app moved, or someone changed it).
    Elsewhere(String),
}

impl State {
    /// One plain line for TOOLS.
    pub fn words(&self) -> String {
        match self {
            State::Unknown => "Not known \u{2014} reading it needs Administrator.".into(),
            State::Off => "Off \u{2014} ThoughtSlayer watches only after you start it.".into(),
            State::On => "On \u{2014} it starts with full protection when you sign in.".into(),
            State::Disabled => "The task exists but is disabled in Task Scheduler.".into(),
            State::Elsewhere(p) => format!("The task starts a different file: {p}"),
        }
    }
}

/// May an Administrator task point at `exe`?
pub fn allowed(exe: &str) -> Result<(), String> {
    match classify_path(exe, &system_drive()) {
        PathClass::ProgramFiles => Ok(()),
        c => Err(format!(
            "Not available: this copy runs from {}. A sign-in task with Administrator rights there would give those rights to \
             anything that replaced the file. Install ThoughtSlayer to Program Files to use it.", c.label())),
    }
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// The task definition. `schtasks`' own defaults would stop it on battery
/// power and after three days, so it is written out in full.
pub fn task_xml(exe: &str, user: &str) -> String {
    let (exe, user) = (escape(exe), escape(user));
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Starts ThoughtSlayer when you sign in. Turn it off in ThoughtSlayer: ACTIONS, TOOLS.</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>false</AllowHardTerminate>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>"{exe}"</Command>
    </Exec>
  </Actions>
</Task>
"#)
}

/// The command of a task definition without surrounding quotes.
fn unquoted(cmd: &str) -> &str { cmd.trim().trim_matches('"') }

/// Read a task definition against the running `exe`.
pub fn state_from(xml: &str, exe: &str) -> State {
    let commands = crate::core::persistence::task_commands(xml);
    let Some(first) = commands.first() else { return State::Elsewhere("(nothing)".into()) };
    if commands.len() != 1 || !unquoted(first).eq_ignore_ascii_case(exe) {
        return State::Elsewhere(commands.join(" ; "));
    }
    let settings = xml.split_once("<Settings>").and_then(|(_, t)| t.split_once("</Settings>")).map_or("", |(s, _)| s);
    if settings.contains("<Enabled>false</Enabled>") { State::Disabled } else { State::On }
}

/// Is this startup entry the task the user just asked this app to make?
pub fn is_own_entry(e: &crate::core::persistence::Entry, exe: &str) -> bool {
    e.loc == crate::core::persistence::Location::Task
        && e.name == format!("\\{TASK_NAME}")
        && unquoted(&e.data).eq_ignore_ascii_case(exe)
}

fn task_file(name: &str) -> PathBuf {
    PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()))
        .join(r"System32\Tasks").join(name)
}

fn decode(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        String::from_utf16_lossy(&bytes[2..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())
    } else {
        String::from_utf8_lossy(bytes).to_string()
    }
}

/// What Task Scheduler holds right now.
pub fn read_state(exe: &str) -> State { state_of(TASK_NAME, exe) }

fn state_of(name: &str, exe: &str) -> State {
    match std::fs::read(task_file(name)) {
        Ok(b) => state_from(&decode(&b), exe),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => State::Off,
        Err(_) => State::Unknown,
    }
}

fn run_schtasks(args: &[&str]) -> Result<(), String> {
    let o = quiet_command("schtasks").args(args).output().map_err(|e| e.to_string())?;
    if o.status.success() { return Ok(()); }
    let msg = String::from_utf8_lossy(&o.stderr).trim().to_string();
    Err(if msg.is_empty() { String::from_utf8_lossy(&o.stdout).trim().to_string() } else { msg })
}

/// Create the task. `scratch` must be a folder only Administrator can write
/// (the app's data folder beside a Program Files exe), so the definition can't
/// be swapped between writing and reading it.
fn enable(exe: &str, scratch: &Path) -> Result<(), String> {
    allowed(exe)?;
    create(TASK_NAME, exe, scratch)
}

/// The account the task should name, as `DOMAIN\name`: the one signed in,
/// provided it is the one this process runs as.
fn task_user(signed_in: Option<(String, String)>, running_as: (String, String)) -> Result<String, String> {
    let Some((domain, name)) = signed_in.filter(|(_, n)| !n.is_empty()) else {
        return Err("Windows didn't name the signed-in user".to_string());
    };
    let full = |d: &str, n: &str| if d.is_empty() { n.to_string() } else { format!("{d}\\{n}") };
    let (my_domain, my_name) = running_as;
    let same = name.eq_ignore_ascii_case(&my_name)
        && (my_domain.is_empty() || domain.eq_ignore_ascii_case(&my_domain));
    if !same {
        let (you, other) = (full(&domain, &name), full(&my_domain, &my_name));
        return Err(format!(
            "Not available: Windows gave ThoughtSlayer Administrator rights through a different account ({other}) than the one \
             signed in ({you}). A sign-in task can't give {you} those rights."));
    }
    Ok(full(&domain, &name))
}

/// (domain, name) this process runs as.
fn running_as() -> (String, String) {
    let var = |k| std::env::var(k).unwrap_or_default();
    (var("USERDOMAIN"), var("USERNAME"))
}

/// (domain, name) signed in to this Windows session, whoever this process
/// runs as.
#[cfg(windows)]
fn signed_in() -> Option<(String, String)> {
    const WTS_CURRENT_SESSION: u32 = u32::MAX;
    const WTS_USER_NAME: u32 = 5;
    const WTS_DOMAIN_NAME: u32 = 7;
    #[link(name = "wtsapi32")]
    extern "system" {
        fn WTSQuerySessionInformationW(server: isize, session: u32, class: u32, buffer: *mut *mut u16, bytes: *mut u32) -> i32;
        fn WTSFreeMemory(p: *mut core::ffi::c_void);
    }
    let ask = |class| unsafe {
        let mut p: *mut u16 = std::ptr::null_mut();
        let mut bytes = 0u32;
        if WTSQuerySessionInformationW(0, WTS_CURRENT_SESSION, class, &mut p, &mut bytes) == 0 || p.is_null() { return None; }
        let units = std::slice::from_raw_parts(p, bytes as usize / 2);
        let n = units.iter().position(|&u| u == 0).unwrap_or(units.len());
        let s = String::from_utf16_lossy(&units[..n]);
        WTSFreeMemory(p.cast());
        Some(s)
    };
    Some((ask(WTS_DOMAIN_NAME)?, ask(WTS_USER_NAME)?))
}
#[cfg(not(windows))]
fn signed_in() -> Option<(String, String)> { None }

fn create(task: &str, exe: &str, scratch: &Path) -> Result<(), String> {
    let user = task_user(signed_in(), running_as())?;
    let mut bytes = vec![0xFF, 0xFE];
    bytes.extend(task_xml(exe, &user).encode_utf16().flat_map(u16::to_le_bytes));
    let file = scratch.join("autostart_task.xml");
    std::fs::write(&file, bytes).map_err(|e| format!("couldn't write the task definition: {e}"))?;
    let made = run_schtasks(&["/Create", "/TN", task, "/XML", &file.to_string_lossy(), "/F"]);
    let _ = std::fs::remove_file(&file);
    made
}

fn disable() -> Result<(), String> { delete(TASK_NAME) }

fn delete(task: &str) -> Result<(), String> {
    run_schtasks(&["/Delete", "/TN", task, "/F"])
}

// ── Worker ─────────────────────────────────────────────────────────

/// `None` = only read the state.
type Ask = Option<bool>;

#[derive(Debug, Clone)]
pub struct Outcome {
    /// What was asked: Some(on) for a change, None for a read.
    pub asked: Option<bool>,
    pub ok:    bool,
    pub msg:   String,
    /// Read back after the change.
    pub state: State,
}

/// Runs `schtasks` off the UI thread.
pub struct Autostart {
    tx: Option<Sender<Ask>>,
    rx: Option<Receiver<Outcome>>,
}

impl Autostart {
    pub fn spawn(exe: String, scratch: PathBuf) -> Self {
        let (tx, ask_rx) = mpsc::channel::<Ask>();
        let (out_tx, rx) = mpsc::channel::<Outcome>();
        let ok = std::thread::Builder::new().name("autostart".into()).spawn(move || {
            for asked in ask_rx {
                let done = match asked { Some(true) => enable(&exe, &scratch), Some(false) => disable(), None => Ok(()) };
                let state = read_state(&exe);
                // The task file decides, not schtasks' exit code.
                let landed = match asked { Some(true) => state == State::On, Some(false) => state == State::Off, None => true };
                let msg = match (&done, asked) {
                    (Err(e), _) => e.clone(),
                    (Ok(()), Some(true)) if landed => "on \u{2014} it starts when you sign in".into(),
                    (Ok(()), Some(false)) if landed => "off \u{2014} the task is deleted".into(),
                    (Ok(()), _) => state.words(),
                };
                if out_tx.send(Outcome { asked, ok: done.is_ok() && landed, msg, state }).is_err() { break; }
                crate::utils::wake::wake();
            }
        }).is_ok();
        if ok { Self { tx: Some(tx), rx: Some(rx) } } else { Self { tx: None, rx: None } }
    }

    /// Ask for a change, or (None) a fresh read. False if the worker is gone.
    pub fn ask(&self, on: Option<bool>) -> bool {
        self.tx.as_ref().map_or(false, |t| t.send(on).is_ok())
    }

    pub fn drain(&self) -> Vec<Outcome> {
        self.rx.as_ref().map_or_else(Vec::new, |r| r.try_iter().collect())
    }
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    const EXE: &str = r"C:\Program Files\ThoughtSlayer\thoughtslayer.exe";

    #[test]
    fn only_a_program_files_copy_may_run_as_administrator_at_sign_in() {
        assert!(allowed(EXE).is_ok());
        for p in [r"C:\Users\a\Documents\ThoughtSlayer\target\release\thoughtslayer.exe",
                  r"C:\Users\a\AppData\Local\Programs\ThoughtSlayer\thoughtslayer.exe",
                  r"C:\tools\thoughtslayer.exe", r"D:\thoughtslayer.exe", ""] {
            assert!(allowed(p).is_err(), "{p}");
        }
    }

    #[test]
    fn the_task_names_the_signed_in_account_or_nobody() {
        let id = |d: &str, n: &str| (d.to_string(), n.to_string());
        assert_eq!(task_user(Some(id("PC", "Ann")), id("pc", "ann")), Ok(r"PC\Ann".into()));
        assert_eq!(task_user(Some(id("", "Ann")), id("PC", "Ann")).ok(), None, "a domain that can't be matched is not a match");
        // Elevated with another account's password: no task, and it says why.
        let e = task_user(Some(id("PC", "Kid")), id("PC", "Admin")).unwrap_err();
        assert!(e.contains(r"PC\Admin") && e.contains(r"PC\Kid"), "{e}");
        assert!(task_user(None, id("PC", "Ann")).is_err());
        assert!(task_user(Some(id("PC", "")), id("PC", "Ann")).is_err());
    }

    /// Live: Windows names the account signed in here, and it is this one.
    #[cfg(windows)]
    #[test]
    #[ignore]
    fn live_signed_in_user() {
        let (s, r) = (signed_in(), running_as());
        println!("signed in {s:?}, running as {r:?}");
        assert!(task_user(s, r).is_ok());
    }

    #[test]
    fn the_definition_reads_back_as_on() {
        let xml = task_xml(EXE, r"PC\Ann & Bo");
        assert!(xml.contains(r"PC\Ann &amp; Bo"));
        assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"), "never stopped after three days");
        assert_eq!(state_from(&xml, EXE), State::On);
        assert_eq!(state_from(&xml, &EXE.to_ascii_uppercase()), State::On);
    }

    /// Elevated live check (run as Administrator): Task Scheduler accepts
    /// the definition and it reads back as written. A task of its own name,
    /// deleted straight after; it never runs (it starts only at sign-in).
    #[test]
    #[ignore]
    fn live_elevated_task() {
        const PROBE: &str = "ThoughtSlayer_selftest";
        let scratch = std::env::temp_dir().join(format!("ts_task_{}", std::process::id()));
        std::fs::create_dir_all(&scratch).unwrap();
        assert_eq!(state_of(PROBE, EXE), State::Off, "no leftover");
        let made = create(PROBE, EXE, &scratch);
        let state = state_of(PROBE, EXE);
        let text = std::fs::read(task_file(PROBE)).map(|b| decode(&b)).unwrap_or_default();
        let gone = delete(PROBE);
        let after = state_of(PROBE, EXE);
        let _ = std::fs::remove_dir_all(&scratch);
        println!("create {made:?}\nstate {state:?}\n{text}\ndelete {gone:?}, after {after:?}");
        assert!(made.is_ok() && state == State::On && gone.is_ok() && after == State::Off);
        for keep in ["<RunLevel>HighestAvailable</RunLevel>", "<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>",
                     "<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"] {
            assert!(text.contains(keep), "Task Scheduler dropped {keep}");
        }
    }

    #[test]
    fn a_disabled_or_changed_task_is_not_on() {
        let xml = task_xml(EXE, "a");
        let off = xml.replace("<Priority>5</Priority>\n    <Enabled>true</Enabled>", "<Priority>5</Priority>\n    <Enabled>false</Enabled>");
        assert_ne!(off, xml);
        assert_eq!(state_from(&off, EXE), State::Disabled);
        let other = xml.replace("thoughtslayer.exe", "other.exe");
        assert!(matches!(state_from(&other, EXE), State::Elsewhere(_)));
        let two = xml.replace("</Exec>", "</Exec><Exec><Command>x.exe</Command></Exec>");
        assert!(matches!(state_from(&two, EXE), State::Elsewhere(_)), "a second action is never ours");
    }
}
