//! "Packed, then uploaded" (INTELLIGENCE_BATCH3_PLAN P7, ATT&CK T1560.001
//! "Archive Collected Data: Archive via Utility").
//!
//! Stealers zip what they took before sending it. The Kernel-File sensor
//! reports archives created new (`.zip .7z .rar .tar .gz .cab`); the ones
//! made in staging places — Temp, app-data folders, Public, Downloads — go
//! into a small ring. There is **no alert of its own**: when EXFIL (an
//! upload-heavy finding) fires for a program that packed an archive in the
//! last 10 minutes, that finding gets +15 and says so, and a STAGING signal
//! joins the incident chain through correlation. The calmest possible form:
//! it only ever strengthens something that already stands on its own.

use std::collections::VecDeque;

use crate::core::identity::PathClass;

pub const TAG: &str = "STAGING";
/// An archive this recent explains an upload.
pub const JOIN_SECS: f64 = 600.0;
const MAX_ARCHIVES: usize = 256;

/// Is this where a stealer would stage its haul?
pub fn staging_place(path: &str, class: PathClass) -> bool {
    matches!(class, PathClass::Temp | PathClass::UserAppData | PathClass::Downloads)
        || path.to_ascii_lowercase().contains(r"\users\public\")
}

#[derive(Debug, Clone, PartialEq)]
pub struct Archive {
    pub pid:  u32,
    pub path: String,
    pub at:   f64,
    /// Already credited to an upload (reported once).
    pub used: bool,
}

/// Recently created archives in staging places (bounded).
#[derive(Debug, Default)]
pub struct StagingRing {
    items: VecDeque<Archive>,
}

impl StagingRing {
    pub fn new() -> Self { Self::default() }

    pub fn note(&mut self, pid: u32, path: &str, at: f64) {
        if pid <= 4 { return; }
        if let Some(a) = self.items.iter_mut().find(|a| a.pid == pid && a.path.eq_ignore_ascii_case(path)) {
            a.at = at;
            return;
        }
        self.items.push_back(Archive { pid, path: path.to_string(), at, used: false });
        while self.items.len() > MAX_ARCHIVES { self.items.pop_front(); }
    }

    /// The newest archive `pid` made within the window before `now` that
    /// hasn't explained an upload yet; marks it used.
    pub fn take_recent(&mut self, pid: u32, now: f64) -> Option<Archive> {
        let a = self.items.iter_mut().rev()
            .find(|a| a.pid == pid && !a.used && now - a.at <= JOIN_SECS && now >= a.at)?;
        a.used = true;
        Some(a.clone())
    }

    /// Drop what's too old to matter.
    pub fn prune(&mut self, now: f64) {
        self.items.retain(|a| now - a.at <= JOIN_SECS);
    }

    pub fn len(&self) -> usize { self.items.len() }
    pub fn is_empty(&self) -> bool { self.items.is_empty() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staging_places_are_user_writable_drop_zones() {
        assert!(staging_place(r"C:\Users\a\AppData\Local\Temp\x.zip", PathClass::Temp));
        assert!(staging_place(r"C:\Users\a\AppData\Roaming\x\y.7z", PathClass::UserAppData));
        assert!(staging_place(r"C:\Users\a\Downloads\x.zip", PathClass::Downloads));
        assert!(staging_place(r"C:\Users\Public\Documents\x.rar", PathClass::UserProfile));
        assert!(!staging_place(r"C:\Users\a\Documents\backup.zip", PathClass::UserProfile));
        assert!(!staging_place(r"C:\Program Files\App\x.cab", PathClass::ProgramFiles));
    }

    #[test]
    fn a_recent_archive_explains_one_upload_by_its_maker() {
        let mut r = StagingRing::new();
        r.note(40, r"C:\T\haul.zip", 100.0);
        r.note(41, r"C:\T\other.zip", 100.0);
        assert!(r.take_recent(99, 200.0).is_none(), "another program");
        let a = r.take_recent(40, 300.0).expect("its own archive");
        assert_eq!(a.path, r"C:\T\haul.zip");
        assert!(r.take_recent(40, 301.0).is_none(), "credited once");
        assert!(r.take_recent(41, 100.0 + JOIN_SECS + 1.0).is_none(), "too old");
        assert!(r.take_recent(41, 50.0).is_none(), "an archive made after the upload doesn't explain it");
    }

    #[test]
    fn the_ring_is_bounded_and_pruned() {
        let mut r = StagingRing::new();
        for i in 0..1000u32 { r.note(10 + i, &format!(r"C:\T\{i}.zip"), i as f64); }
        assert_eq!(r.len(), MAX_ARCHIVES);
        r.prune(5000.0);
        assert!(r.is_empty());
        r.note(4, r"C:\T\sys.zip", 1.0);
        assert!(r.is_empty(), "the kernel's own I/O isn't a program");
    }
}
