//! Persistent connection log — ring buffer capturing every connection.
//!
//! Geo resolution is intentionally deferred and manual to avoid CPU
//! overhead and timing-correlated lookup patterns.

use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::core::models::{Classification, ConnectionKey, GeoInfo};

pub const MAX_ENTRIES: usize = 10_000;

// ── LogEntry ───────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub entry_id:       u64,
    pub timestamp:      f64,
    pub remote_addr:    String,
    pub remote_port:    u16,
    pub local_addr:     String,
    pub local_port:     u16,
    pub protocol:       String,
    pub pid:            u32,
    pub process_name:   String,
    /// The program's file when the entry was made ("" in logs written
    /// before it was recorded): replay names no file it didn't record.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub process_path:   String,
    pub state:          String,
    /// The verdict now: later marks and re-judgements rewrite it.
    pub classification: Classification,
    /// The verdict when the connection was logged (None in logs written
    /// before it was recorded): what replay shows, never rewritten by
    /// `reclassify`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cls_then:       Option<Classification>,
    pub duration:       f64,
    pub geo:            Option<GeoInfo>,
    pub still_active:   bool,
    // conn_key is reconstructed from the fields above on load; skip to avoid redundancy.
    #[serde(skip)]
    conn_key: ConnectionKey,
}

// ── ConnectionLog ──────────────────────────────────────────────────

pub struct ConnectionLog {
    entries:      VecDeque<LogEntry>,
    /// Still-open connection → its newest entry. Entry ids are strictly
    /// increasing along `entries`, so an id is located by binary search — the
    /// old `id → index` map had to be fully rebuilt (10 000 inserts) on *every*
    /// add once the ring was full, because each eviction shifted all indices.
    key_to_id:    HashMap<ConnectionKey, u64>,
    next_id:      u64,
    max_entries:  usize,
    /// Changed since the last `save` — the 30 s autosave skips the ~MB JSON
    /// serialization + write when nothing happened.
    dirty:        std::cell::Cell<bool>,
}

impl ConnectionLog {
    pub fn new() -> Self {
        Self {
            entries:     VecDeque::new(),
            key_to_id:   HashMap::new(),
            next_id:     0,
            max_entries: MAX_ENTRIES,
            dirty:       std::cell::Cell::new(false),
        }
    }

    /// Append a new entry. Evicts the oldest entry if at capacity.
    /// Returns the entry_id.
    pub fn add(
        &mut self,
        key: &ConnectionKey,
        pid: u32,
        state: &str,
        process_name: &str,
        process_path: &str,
        classification: Classification,
    ) -> u64 {
        // Evict oldest if at capacity. Only drop the key mapping if it still
        // points at the evicted entry — a newer entry may have reused the same
        // 5-tuple, and removing its mapping would orphan it (never closed).
        while self.entries.len() >= self.max_entries {
            match self.entries.pop_front() {
                Some(evicted) => {
                    if self.key_to_id.get(&evicted.conn_key) == Some(&evicted.entry_id) {
                        self.key_to_id.remove(&evicted.conn_key);
                    }
                }
                None => break,
            }
        }

        let entry_id = self.next_id;
        self.next_id += 1;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();

        let entry = LogEntry {
            entry_id,
            timestamp:      now,
            remote_addr:    key.remote_addr.clone(),
            remote_port:    key.remote_port,
            local_addr:     key.local_addr.clone(),
            local_port:     key.local_port,
            protocol:       key.protocol.clone(),
            pid,
            process_name:   process_name.to_string(),
            process_path:   process_path.to_string(),
            state:          state.to_string(),
            classification,
            cls_then:       Some(classification),
            duration:       0.0,
            geo:            None,
            still_active:   true,
            conn_key:       key.clone(),
        };

        self.entries.push_back(entry);
        self.key_to_id.insert(key.clone(), entry_id);
        self.dirty.set(true);

        entry_id
    }

    /// Mark a connection closed and stamp its final duration.
    pub fn close_entry(&mut self, key: &ConnectionKey) {
        let eid = match self.key_to_id.remove(key) {
            Some(id) => id,
            None => return,
        };
        let idx = match self.index_of(eid) {
            Some(i) => i,
            None => return,
        };
        self.dirty.set(true);
        if let Some(entry) = self.entries.get_mut(idx) {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs_f64();
            entry.still_active = false;
            entry.duration = (now - entry.timestamp).max(0.0);
        }
    }

    /// Run geo lookup for given entry IDs. Returns count resolved.
    #[allow(dead_code)] // deferred/manual log geo-resolution — feature kept for future wiring
    pub fn resolve_geo(
        &mut self,
        entry_ids: &[u64],
        geo: &mut crate::core::geo::GeoLocator,
    ) -> usize {
        let mut resolved = 0;
        let mut ip_cache: HashMap<String, GeoInfo> = HashMap::new();

        for &eid in entry_ids {
            let idx = match self.index_of(eid) {
                Some(i) => i,
                None => continue,
            };
            if let Some(entry) = self.entries.get_mut(idx) {
                let ip = entry.remote_addr.clone();
                let geo_info = ip_cache.entry(ip.clone())
                    .or_insert_with(|| geo.lookup(&ip))
                    .clone();
                entry.geo = Some(geo_info);
                resolved += 1;
            }
        }
        resolved
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.key_to_id.clear();
        self.dirty.set(true);
    }

    /// Position of `entry_id` in `entries` (ids are strictly increasing).
    fn index_of(&self, entry_id: u64) -> Option<usize> {
        let (a, b) = self.entries.as_slices();
        if let Ok(i) = a.binary_search_by_key(&entry_id, |e| e.entry_id) { return Some(i); }
        b.binary_search_by_key(&entry_id, |e| e.entry_id).ok().map(|i| i + a.len())
    }

    /// Re-label the newest logged entry for exactly this connection (used when
    /// a verdict arrives after the fact, e.g. a background signature check).
    /// While that connection is still open the new verdict is also its
    /// verdict "then"; once closed, only today's verdict changes.
    /// Returns whether an entry was found.
    pub fn reclassify_latest(&mut self, key: &ConnectionKey, cls: Classification) -> bool {
        let hit = self.entries.iter_mut().rev().find(|e| {
            e.remote_addr == key.remote_addr && e.remote_port == key.remote_port
                && e.local_port == key.local_port && e.local_addr == key.local_addr
                && e.protocol == key.protocol
        });
        match hit {
            Some(e) => {
                if e.classification != cls { e.classification = cls; self.dirty.set(true); }
                if e.still_active && e.cls_then != Some(cls) { e.cls_then = Some(cls); self.dirty.set(true); }
                true
            }
            None => false,
        }
    }

    /// Re-label every logged entry for `ip` (user marked it FRIEND/FOE/UNKNOWN),
    /// so the LOG tab and the MAP — which draws from the log — stop showing the
    /// stale verdict. The verdict at the time (`cls_then`) is kept for replay.
    pub fn reclassify(&mut self, ip: &str, cls: Classification) {
        let mut changed = false;
        for e in self.entries.iter_mut().filter(|e| e.remote_addr == ip) {
            if e.classification != cls { e.classification = cls; changed = true; }
        }
        if changed { self.dirty.set(true); }
    }

    pub fn entries(&self) -> &VecDeque<LogEntry> {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Tests elsewhere set entry times (the log stamps "now").
    #[cfg(test)]
    pub fn entries_mut_for_tests(&mut self) -> &mut VecDeque<LogEntry> { &mut self.entries }

    /// Save entries to a JSON file.  Only the entries Vec is stored;
    /// the in-memory maps are cheap to rebuild on load.
    pub fn save(&self, path: &Path) {
        if !self.dirty.get() && path.exists() { return; }
        let list: Vec<&LogEntry> = self.entries.iter().collect();
        let json = { let _s = crate::utils::perf::span("conn_log_serialize"); serde_json::to_string(&list) };
        if let Ok(json) = json {
            // The crash-safe write (flush to disk: ~40 ms for 2.8 MB) runs on
            // the background writer, not the UI thread; exit waits for it.
            crate::utils::fsx::write_atomic_later(path, json.into_bytes());
            self.dirty.set(false);
        }
    }

    /// Load entries from a JSON file. Returns `None` if the file is
    /// absent or malformed.  The caller should set `next_id` to one
    /// past the max entry_id found in the returned log.
    pub fn load(path: &Path) -> Option<Self> {
        let data = match std::fs::read_to_string(path) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            // There but unreadable or malformed: the caller starts an empty
            // log and the next save would overwrite up to 10,000 entries.
            // Move the file aside first (the app says so in ALERTS).
            Err(_) => { crate::utils::fsx::quarantine(path); return None; }
        };
        let parsed = match serde_json::from_str::<Vec<LogEntry>>(&data) {
            Ok(v) => v,
            Err(_) => { crate::utils::fsx::quarantine(path); return None; }
        };
        let mut entries: VecDeque<LogEntry> = parsed.into_iter().collect();

        // Clamp to ring-buffer size
        while entries.len() > MAX_ENTRIES {
            entries.pop_front();
        }

        // Reconstruct conn_key and index maps from the serialized fields.
        // Entry ids must be strictly increasing for `index_of`'s binary search.
        // Files written by this code always are; sort defensively anyway (a
        // stable sort keeps chronological order for any duplicate ids).
        let mut v: Vec<LogEntry> = entries.into_iter().collect();
        v.sort_by_key(|e| e.entry_id);
        v.dedup_by_key(|e| e.entry_id);
        let mut entries: VecDeque<LogEntry> = v.into_iter().collect();

        let mut key_to_id: HashMap<ConnectionKey, u64> = HashMap::new();
        let mut next_id = 0u64;

        for entry in entries.iter_mut() {
            // Rebuild the private conn_key field from public address fields.
            entry.conn_key = ConnectionKey {
                protocol:    entry.protocol.clone(),
                local_addr:  entry.local_addr.clone(),
                local_port:  entry.local_port,
                remote_addr: entry.remote_addr.clone(),
                remote_port: entry.remote_port,
                owner:       ConnectionKey::owner_for(&entry.protocol, entry.pid),
            };
            // Only track still-active entries in key_to_id (closed ones are
            // no longer indexable by key, matching original add/close semantics).
            if entry.still_active {
                key_to_id.insert(entry.conn_key.clone(), entry.entry_id);
            }
            if entry.entry_id >= next_id {
                next_id = entry.entry_id + 1;
            }
        }

        Some(Self { entries, key_to_id, next_id, max_entries: MAX_ENTRIES,
                    dirty: std::cell::Cell::new(false) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(port: u16) -> ConnectionKey {
        ConnectionKey { protocol: "TCP".into(), owner: 0, local_addr: "10.0.0.2".into(), local_port: port,
                        remote_addr: "1.2.3.4".into(), remote_port: 443 }
    }

    #[test]
    fn close_finds_entries_after_ring_eviction() {
        let mut log = ConnectionLog::new();
        log.max_entries = 3;
        for p in 0..5 { log.add(&key(p), 1, "ESTABLISHED", "a.exe", "", Classification::Unknown); }
        assert_eq!(log.len(), 3);
        log.close_entry(&key(3));
        let e = log.entries().iter().find(|e| e.local_port == 3).unwrap();
        assert!(!e.still_active);
        assert!(log.entries().iter().find(|e| e.local_port == 4).unwrap().still_active);
    }

    #[test]
    fn evicting_old_entry_keeps_newer_mapping_for_reused_key() {
        let mut log = ConnectionLog::new();
        log.max_entries = 2;
        log.add(&key(7), 1, "ESTABLISHED", "a.exe", "", Classification::Unknown); // id 0
        log.add(&key(7), 1, "ESTABLISHED", "a.exe", "", Classification::Unknown); // id 1 reuses key
        log.add(&key(8), 1, "ESTABLISHED", "a.exe", "", Classification::Unknown); // evicts id 0
        log.close_entry(&key(7));
        let e = log.entries().iter().find(|e| e.entry_id == 1).unwrap();
        assert!(!e.still_active, "newer entry for the reused key must still be closable");
    }

    #[test]
    fn reclassify_updates_all_entries_for_ip() {
        let mut log = ConnectionLog::new();
        log.add(&key(1), 1, "ESTABLISHED", "a.exe", "", Classification::Unknown);
        log.add(&key(2), 1, "ESTABLISHED", "a.exe", "", Classification::Unknown);
        log.reclassify("1.2.3.4", Classification::Friend);
        assert!(log.entries().iter().all(|e| e.classification == Classification::Friend));
    }

    /// BATCH4 second audit #16: a later re-label keeps the verdict at the
    /// time; an old log without it still loads (and so does one without paths).
    #[test]
    fn the_verdict_then_survives_reclassify_and_old_logs_load() {
        let mut log = ConnectionLog::new();
        log.add(&key(1), 1, "ESTABLISHED", "a.exe", r"C:\a\a.exe", Classification::Foe);
        log.close_entry(&key(1));
        log.add(&key(2), 1, "ESTABLISHED", "a.exe", "", Classification::Unknown);
        log.reclassify("1.2.3.4", Classification::Unknown);
        let e = &log.entries()[0];
        assert_eq!((e.classification, e.cls_then, e.process_path.as_str()), (Classification::Unknown, Some(Classification::Foe), r"C:\a\a.exe"));
        // A closed entry's "then" stays; the open one follows its own late verdict.
        log.reclassify_latest(&key(1), Classification::Friend);
        log.reclassify_latest(&key(2), Classification::Foe);
        assert_eq!(log.entries()[0].cls_then, Some(Classification::Foe));
        assert_eq!(log.entries()[1].cls_then, Some(Classification::Foe));
        let p = std::env::temp_dir().join(format!("ts_connlog_old_{}.json", std::process::id()));
        std::fs::write(&p, r#"[{"entry_id":0,"timestamp":1.0,"remote_addr":"1.2.3.4","remote_port":443,"local_addr":"10.0.0.2","local_port":1,"protocol":"TCP","pid":1,"process_name":"a.exe","state":"ESTABLISHED","classification":"Foe","duration":1.0,"geo":null,"still_active":false}]"#).unwrap();
        let old = ConnectionLog::load(&p).expect("an old log loads");
        let _ = std::fs::remove_file(&p);
        assert_eq!((old.entries()[0].cls_then, old.entries()[0].process_path.as_str()), (None, ""));
    }
}
