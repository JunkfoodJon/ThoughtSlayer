//! "A program launched from a USB stick went online" (INTELLIGENCE_BATCH3_PLAN
//! P6, ATT&CK T1091 "Replication Through Removable Media").
//!
//! Running programs straight from a USB stick is rare now, and one that
//! reaches the internet is rarer still — it's how worms that spread by stick
//! (and "found a USB drive in the car park" attacks) announce themselves. On a
//! program's first public outbound connection, its drive is checked once
//! (`GetDriveTypeW` = `DRIVE_REMOVABLE`, cached per letter for a minute, so a
//! stick plugged in later is seen). Unsigned 70, signed 45 (portable apps).
//! Once per program path per session. Only true removable media counts: USB
//! hard drives report themselves as fixed disks.

use std::collections::{HashMap, HashSet};

pub const TAG: &str = "USB-RUN";
const DRIVE_REMOVABLE: u32 = 2;
const CACHE_SECS: f64 = 60.0;

/// The drive letter a path lives on ("E:\x.exe" → 'E'; `\\?\E:\…` too).
/// None for UNC paths, device paths and relative paths.
pub fn drive_letter(path: &str) -> Option<char> {
    let p = path.trim();
    let p = p.strip_prefix(r"\\?\").or_else(|| p.strip_prefix(r"\??\")).unwrap_or(p);
    let b = p.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/'))
        .then(|| (b[0] as char).to_ascii_uppercase())
}

/// The OS answer for one drive (`GetDriveTypeW` on "X:\").
#[cfg(windows)]
pub fn drive_type(letter: char) -> u32 {
    #[link(name = "kernel32")]
    extern "system" { fn GetDriveTypeW(root: *const u16) -> u32; }
    let root: Vec<u16> = format!("{}:\\", letter).encode_utf16().chain(std::iter::once(0)).collect();
    unsafe { GetDriveTypeW(root.as_ptr()) }
}

#[cfg(not(windows))]
pub fn drive_type(_letter: char) -> u32 { 0 }

/// Drive types cached per letter, and what has been reported.
#[derive(Debug, Default)]
pub struct RemovableWatch {
    cache:    HashMap<char, (u32, f64)>,
    reported: HashSet<String>,
}

impl RemovableWatch {
    pub fn new() -> Self { Self::default() }

    /// Is `path` on removable media? `probe` asks the OS (injected for tests).
    pub fn on_removable(&mut self, path: &str, now: f64, probe: impl Fn(char) -> u32) -> bool {
        let Some(l) = drive_letter(path) else { return false };
        let t = match self.cache.get(&l) {
            Some(&(t, at)) if now - at < CACHE_SECS => t,
            _ => { let t = probe(l); self.cache.insert(l, (t, now)); t }
        };
        t == DRIVE_REMOVABLE
    }

    /// First time for this path this session?
    pub fn first(&mut self, path: &str) -> bool {
        if self.reported.len() > 4096 { self.reported.clear(); }
        self.reported.insert(path.trim().to_ascii_lowercase())
    }
}

/// Severity: an unsigned program from a stick is the worm pattern; a signed
/// portable app is a note.
pub fn severity(signed: bool) -> u8 { if signed { 45 } else { 70 } }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drive_letters_are_read_from_paths() {
        assert_eq!(drive_letter(r"E:\tools\x.exe"), Some('E'));
        assert_eq!(drive_letter(r"e:/x.exe"), Some('E'));
        assert_eq!(drive_letter(r"\\?\F:\x.exe"), Some('F'));
        assert_eq!(drive_letter(r"\??\G:\x.exe"), Some('G'));
        assert_eq!(drive_letter(r"\\server\share\x.exe"), None);
        assert_eq!(drive_letter(r"\Device\HarddiskVolume3\x.exe"), None);
        assert_eq!(drive_letter("x.exe"), None);
        assert_eq!(drive_letter("E:"), None);
    }

    #[test]
    fn removable_drives_are_cached_and_rechecked() {
        let mut w = RemovableWatch::new();
        let probes = std::cell::Cell::new(0);
        let probe = |l: char| { probes.set(probes.get() + 1); if l == 'E' { 2 } else { 3 } };
        assert!(w.on_removable(r"E:\a.exe", 0.0, probe));
        assert!(!w.on_removable(r"C:\a.exe", 0.0, probe));
        assert!(w.on_removable(r"E:\b.exe", 10.0, probe));
        assert_eq!(probes.get(), 2, "cached within a minute");
        // The stick was swapped for a fixed disk on the same letter: rechecked after a minute.
        let fixed = |_: char| 3;
        assert!(!w.on_removable(r"E:\a.exe", 100.0, fixed));
        assert!(!w.on_removable(r"\\srv\s\x.exe", 0.0, probe), "network paths aren't sticks");
    }

    #[test]
    fn reported_once_per_path_and_severity_by_signature() {
        let mut w = RemovableWatch::new();
        assert!(w.first(r"E:\A.exe"));
        assert!(!w.first(r"e:\a.exe"));
        assert_eq!((severity(false), severity(true)), (70, 45));
    }

    #[cfg(windows)]
    #[test]
    fn the_system_drive_is_not_removable() {
        let d = crate::core::identity::system_drive().chars().next().unwrap_or('c');
        assert_ne!(drive_type(d.to_ascii_uppercase()), DRIVE_REMOVABLE);
    }
}
