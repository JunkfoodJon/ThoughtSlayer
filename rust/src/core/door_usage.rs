//! Door usage — the learning half of EXPOSURE fixes.
//!
//! For every open door, what has actually come through it: which devices, on
//! which kind of network (public / private / work), how often and when — and
//! for how long ThoughtSlayer has watched it open. From that evidence, one
//! plain recommendation per door, fitted to THIS computer and the way its
//! owner uses it:
//! * nobody has used it in days of watching → turn it off;
//! * only devices on your own network use it → close it on public networks;
//! * it's used on public networks → leave it, unless that wasn't you;
//! * not watched long enough yet → say so (and fall back to the safe default).
//!
//! Local only (`data/door_usage.json`, bounded, atomic writes); nothing is
//! ever sent anywhere. A corrupt file is quarantined, never trusted.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Doors tracked (a machine has a few dozen).
const MAX_DOORS: usize = 256;
/// Distinct devices remembered per door (the most recent).
const MAX_PEERS: usize = 16;
/// Watched this long (open, while ThoughtSlayer ran) with no use → "unused".
pub const LEARN_SECS: f64 = 2.0 * 86_400.0;

/// The kind of network a use happened on (Windows' network category, read
/// from the firewall's current profile).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetKind { Public, Private, Work, Unknown }

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Peer {
    pub ip:   String,
    pub last: f64,
    pub uses: u64,
}

/// Everything learned about one door.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Usage {
    /// First seen open (UNIX).
    pub first_open: f64,
    /// Last seen open.
    pub last_open:  f64,
    /// Seconds it was seen open while ThoughtSlayer ran.
    pub watched:    f64,
    pub uses:       u64,
    /// Last use (UNIX); 0 = never.
    pub last_use:   f64,
    #[serde(default)]
    pub peers:      Vec<Peer>,
    #[serde(default)]
    pub public_uses:  u64,
    #[serde(default)]
    pub private_uses: u64,
    #[serde(default)]
    pub work_uses:    u64,
    #[serde(default)]
    pub unknown_uses: u64,
}

#[derive(Serialize, Deserialize, Default)]
struct UsageFile {
    #[serde(default)]
    doors: HashMap<String, Usage>,
}

pub struct DoorUsage {
    path:  PathBuf,
    doors: HashMap<String, Usage>,
    dirty: bool,
}

impl DoorUsage {
    pub fn new(data_dir: &Path) -> Self {
        let path = data_dir.join("door_usage.json");
        // `read_store`: missing = fresh start; there but unreadable = moved aside.
        let doors = match crate::utils::fsx::read_store(&path).ok_or(()) {
            Ok(t) => match serde_json::from_str::<UsageFile>(&t) {
                Ok(f) => f.doors,
                Err(_) => { let _ = crate::utils::fsx::quarantine(&path); HashMap::new() }
            },
            Err(_) => HashMap::new(),
        };
        Self { path, doors, dirty: false }
    }

    #[cfg(test)]
    fn mem() -> Self { Self { path: std::env::temp_dir().join("ts_door_usage_unused.json"), doors: HashMap::new(), dirty: false } }

    /// The door (`door_fix::Target` key) was open for the last `dt` seconds.
    pub fn observe_open(&mut self, key: &str, now: f64, dt: f64) {
        let u = self.doors.entry(key.to_string()).or_default();
        if u.first_open == 0.0 { u.first_open = now; }
        u.last_open = now;
        u.watched += dt.clamp(0.0, 3_600.0);
        self.dirty = true;
        self.bound();
    }

    /// Another computer came in through the door.
    pub fn observe_use(&mut self, key: &str, peer: &str, kind: NetKind, now: f64) {
        let u = self.doors.entry(key.to_string()).or_default();
        if u.first_open == 0.0 { u.first_open = now; }
        u.uses += 1;
        u.last_use = now;
        match kind {
            NetKind::Public => u.public_uses += 1,
            NetKind::Private => u.private_uses += 1,
            NetKind::Work => u.work_uses += 1,
            NetKind::Unknown => u.unknown_uses += 1,
        }
        match u.peers.iter_mut().find(|p| p.ip == peer) {
            Some(p) => { p.last = now; p.uses += 1; }
            None => {
                if u.peers.len() >= MAX_PEERS {
                    // Forget the device seen longest ago.
                    if let Some(i) = u.peers.iter().enumerate().min_by(|a, b| a.1.last.total_cmp(&b.1.last)).map(|(i, _)| i) {
                        u.peers.remove(i);
                    }
                }
                u.peers.push(Peer { ip: peer.to_string(), last: now, uses: 1 });
            }
        }
        self.dirty = true;
        self.bound();
    }

    pub fn get(&self, key: &str) -> Option<&Usage> { self.doors.get(key) }

    fn bound(&mut self) {
        if self.doors.len() <= MAX_DOORS { return; }
        // Drop the doors not seen open for the longest.
        let mut keys: Vec<(String, f64)> = self.doors.iter().map(|(k, u)| (k.clone(), u.last_open.max(u.last_use))).collect();
        keys.sort_by(|a, b| a.1.total_cmp(&b.1));
        for (k, _) in keys.into_iter().take(self.doors.len() - MAX_DOORS) { self.doors.remove(&k); }
    }

    pub fn save_if_dirty(&mut self) {
        if !self.dirty { return; }
        self.dirty = false;
        if let Some(parent) = self.path.parent() { let _ = std::fs::create_dir_all(parent); }
        if let Ok(json) = serde_json::to_string(&UsageFile { doors: self.doors.clone() }) {
            let _ = crate::utils::fsx::write_atomic(&self.path, json);
        }
    }
}

/// What the evidence says about one door.
#[derive(Debug, Clone, PartialEq)]
pub enum Advice {
    /// Not watched long enough to know.
    Learning { watched: f64 },
    /// Watched for days; no other computer used it.
    Unused { watched: f64 },
    /// Used only from your own (private / work) networks.
    OwnNetwork { devices: usize, last: f64 },
    /// Used on a public network (or on a network of unknown kind).
    UsedElsewhere { devices: usize, last: f64, public: bool },
}

/// The fix the evidence points to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suggest {
    /// Turn the feature off (or close it everywhere when it can't be).
    TurnOff,
    /// Close it on public networks only.
    ClosePublic,
    /// Nothing firm — it's in use.
    Nothing,
    /// Not enough evidence: the door's usual default.
    Default,
}

pub fn advise(u: Option<&Usage>) -> Advice {
    let Some(u) = u else { return Advice::Learning { watched: 0.0 } };
    if u.uses == 0 {
        return if u.watched >= LEARN_SECS { Advice::Unused { watched: u.watched } }
               else { Advice::Learning { watched: u.watched } };
    }
    let devices = u.peers.len();
    if u.public_uses == 0 && u.unknown_uses == 0 {
        Advice::OwnNetwork { devices, last: u.last_use }
    } else {
        Advice::UsedElsewhere { devices, last: u.last_use, public: u.public_uses > 0 }
    }
}

fn span(secs: f64) -> String {
    let s = secs.max(0.0);
    if s < 3_600.0 { format!("{} min", (s / 60.0).round().max(1.0) as u64) }
    else if s < 2.0 * 86_400.0 { format!("{} h", (s / 3_600.0).round() as u64) }
    else { format!("{} days", (s / 86_400.0).round() as u64) }
}

fn devices(n: usize) -> String { if n == 1 { "1 device".into() } else { format!("{} devices", n) } }

impl Advice {
    pub fn suggest(&self) -> Suggest {
        match self {
            Advice::Learning { .. } => Suggest::Default,
            Advice::Unused { .. } => Suggest::TurnOff,
            Advice::OwnNetwork { .. } => Suggest::ClosePublic,
            Advice::UsedElsewhere { .. } => Suggest::Nothing,
        }
    }

    /// The EXPOSURE column: a few words.
    pub fn short(&self, now: f64) -> String {
        match self {
            Advice::Learning { watched } if *watched < 60.0 => "learning".into(),
            Advice::Learning { watched } => format!("learning \u{00B7} {}", span(*watched)),
            Advice::Unused { watched } => format!("no one \u{00B7} {}", span(*watched)),
            Advice::OwnNetwork { devices: d, last } | Advice::UsedElsewhere { devices: d, last, .. } =>
                format!("{} \u{00B7} {} ago", devices(*d), span(now - last)),
        }
    }

    /// One plain sentence with the evidence.
    pub fn sentence(&self, now: f64) -> String {
        match self {
            Advice::Learning { watched } if *watched < 60.0 =>
                "Just started watching this door \u{2014} ThoughtSlayer learns who uses it before recommending anything.".into(),
            Advice::Learning { watched } => format!(
                "Watched for {} so far and no other computer has used it \u{2014} still learning (recommendations firm up after {} of watching).",
                span(*watched), span(LEARN_SECS)),
            Advice::Unused { watched } => format!(
                "No other computer has used it in {} of watching \u{2014} safe to turn off.", span(*watched)),
            Advice::OwnNetwork { devices: d, last } => format!(
                "Used only on your own network, by {} (last {} ago) \u{2014} close it on public networks and keep it at home.",
                devices(*d), span(now - last)),
            Advice::UsedElsewhere { devices: d, last, public } => format!(
                "Used by {} (last {} ago){} \u{2014} closing it would stop that; do it only if it wasn't you.",
                devices(*d), span(now - last), if *public { ", including on a public network" } else { "" }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advice_follows_the_evidence() {
        let mut d = DoorUsage::mem();
        let t = 1_790_000_000.0;
        assert_eq!(advise(d.get("smb")).suggest(), Suggest::Default, "never seen: default");
        d.observe_open("smb", t, 3_600.0);
        assert!(matches!(advise(d.get("smb")), Advice::Learning { .. }));
        for i in 0..60 { d.observe_open("smb", t + i as f64 * 3_600.0, 3_600.0); }
        let a = advise(d.get("smb"));
        assert!(matches!(a, Advice::Unused { .. }), "{a:?}");
        assert_eq!(a.suggest(), Suggest::TurnOff);
        assert!(a.sentence(t).contains("safe to turn off"));

        d.observe_use("smb", "192.168.1.20", NetKind::Private, t + 100.0);
        d.observe_use("smb", "192.168.1.21", NetKind::Private, t + 200.0);
        d.observe_use("smb", "192.168.1.20", NetKind::Private, t + 300.0);
        let a = advise(d.get("smb"));
        assert_eq!(a, Advice::OwnNetwork { devices: 2, last: t + 300.0 });
        assert_eq!(a.suggest(), Suggest::ClosePublic);
        assert!(a.short(t + 300.0 + 7_200.0).starts_with("2 devices \u{00B7} 2 h ago"), "{}", a.short(t + 7_500.0));

        d.observe_use("smb", "10.0.0.9", NetKind::Public, t + 400.0);
        let a = advise(d.get("smb"));
        assert!(matches!(a, Advice::UsedElsewhere { public: true, devices: 3, .. }), "{a:?}");
        assert_eq!(a.suggest(), Suggest::Nothing);
        assert!(a.sentence(t + 500.0).contains("only if it wasn't you"));
    }

    #[test]
    fn bounded_and_persisted_with_quarantine() {
        let mut d = DoorUsage::mem();
        let t = 1_790_000_000.0;
        for i in 0..40 { d.observe_use("rdp", &format!("203.0.113.{i}"), NetKind::Public, t + i as f64); }
        let u = d.get("rdp").unwrap();
        assert_eq!(u.peers.len(), MAX_PEERS, "devices are bounded");
        assert!(u.peers.iter().any(|p| p.ip == "203.0.113.39"), "the newest is kept");
        assert!(!u.peers.iter().any(|p| p.ip == "203.0.113.0"), "the oldest went");
        for i in 0..(MAX_DOORS + 20) { d.observe_open(&format!("tcp{}", 1000 + i), t + i as f64, 1.0); }
        assert!(d.doors.len() <= MAX_DOORS);
        // A huge dt can't inflate the watched time.
        d.observe_open("x", t + 1e6, 1e9); // (the newest, so the bound keeps it)
        assert!(d.get("x").unwrap().watched <= 3_600.0);

        let dir = std::env::temp_dir().join(format!("ts_door_usage_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        {
            let mut a = DoorUsage::new(&dir);
            a.observe_use("smb", "192.168.1.5", NetKind::Private, t);
            a.save_if_dirty();
        }
        assert_eq!(DoorUsage::new(&dir).get("smb").map(|u| u.uses), Some(1));
        std::fs::write(dir.join("door_usage.json"), b"{ broken").unwrap();
        assert!(DoorUsage::new(&dir).get("smb").is_none(), "corrupt → start over");
        assert!(!dir.join("door_usage.json").exists(), "quarantined, not trusted");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
