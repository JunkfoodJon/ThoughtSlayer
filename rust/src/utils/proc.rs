//! Process-spawning helpers.

/// Build a `std::process::Command` that does NOT flash a console window on
/// Windows.
///
/// `std::process::Command` launches console subprocesses (`netsh`, `powershell`)
/// with a **visible console window** by default. For a GUI app (ThoughtSlayer is
/// `windows_subsystem = "windows"`, so it has no console of its own) that means
/// an ugly terminal pops up on every firewall rule change and blocklist
/// download. The `CREATE_NO_WINDOW` creation flag suppresses it. No-op on
/// non-Windows targets.
pub fn quiet_command(program: &str) -> std::process::Command {
    let mut cmd = std::process::Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}
