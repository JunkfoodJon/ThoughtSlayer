//! Crash-safe file writes.
//!
//! `std::fs::write` truncates the destination *before* writing, so a crash,
//! power loss or kill mid-write leaves a torn or empty JSON store — and several
//! loaders here treat an unparsable store as "empty" and then overwrite it with
//! defaults, silently destroying user data (friends/foes, playbooks, LAN trust
//! labels, baselines, the connection log). `write_atomic` writes a sibling temp
//! file, flushes it to disk, then renames it over the target (an atomic replace
//! on NTFS via `MoveFileExW(MOVEFILE_REPLACE_EXISTING)`, which is what
//! `std::fs::rename` uses on Windows).

use std::io::Write;
use std::path::Path;

pub fn write_atomic(path: &Path, bytes: impl AsRef<[u8]>) -> std::io::Result<()> {
    let file_name = path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "data".to_string());
    let tmp = path.with_file_name(format!(".{}.tmp", file_name));
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(bytes.as_ref())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        e
    })
}

// ── Background writes ──────────────────────────────────────────────
//
// A crash-safe write ends with a flush to disk (`sync_all`), which can take
// 10–50 ms on an SSD and far more on a spinning disk or a busy laptop — and the
// periodic saves (window position, connection log, session state) used to pay
// it on the UI thread, a visible hitch every few seconds. `write_atomic_later`
// hands the bytes to one background writer instead: same crash-safe write,
// writes to the same file coalesce (the latest wins), and `flush_writes` waits
// for everything queued (on exit), so nothing is lost.

use std::sync::atomic::{AtomicUsize, Ordering};

struct Writer {
    tx: std::sync::mpsc::Sender<(std::path::PathBuf, Vec<u8>)>,
}

static WRITER: std::sync::OnceLock<Option<std::sync::Mutex<Writer>>> = std::sync::OnceLock::new();
/// Writes queued and not yet done.
static PENDING: AtomicUsize = AtomicUsize::new(0);

fn writer() -> Option<&'static std::sync::Mutex<Writer>> {
    WRITER.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel::<(std::path::PathBuf, Vec<u8>)>();
        let spawned = std::thread::Builder::new().name("disk_writer".into()).spawn(move || {
            while let Ok(first) = rx.recv() {
                // Coalesce whatever else is queued: per file, the latest wins.
                let mut batch: Vec<(std::path::PathBuf, Vec<u8>)> = vec![first];
                let mut n = 1usize;
                while let Ok(next) = rx.try_recv() {
                    n += 1;
                    match batch.iter_mut().find(|(p, _)| *p == next.0) {
                        Some(slot) => slot.1 = next.1,
                        None => batch.push(next),
                    }
                }
                for (path, bytes) in batch {
                    if let Err(e) = write_atomic(&path, &bytes) {
                        log::warn!("couldn't save {}: {}", path.display(), e);
                    }
                }
                PENDING.fetch_sub(n, Ordering::SeqCst);
            }
        });
        spawned.ok().map(|_| std::sync::Mutex::new(Writer { tx }))
    }).as_ref()
}

/// Crash-safe write, done by the background writer (falls back to writing
/// right here if the writer can't run).
pub fn write_atomic_later(path: &Path, bytes: Vec<u8>) {
    let mut bytes = bytes;
    if let Some(w) = writer() {
        PENDING.fetch_add(1, Ordering::SeqCst);
        if let Ok(w) = w.lock() {
            match w.tx.send((path.to_path_buf(), bytes)) {
                Ok(()) => return,
                Err(std::sync::mpsc::SendError((_, b))) => bytes = b,
            }
        }
        PENDING.fetch_sub(1, Ordering::SeqCst);
    }
    if let Err(e) = write_atomic(path, &bytes) { log::warn!("couldn't save {}: {}", path.display(), e); }
}

/// Wait (up to `timeout`) until every queued write is on disk. Call on exit.
pub fn flush_writes(timeout: std::time::Duration) -> bool {
    let t0 = std::time::Instant::now();
    while PENDING.load(Ordering::SeqCst) > 0 {
        if t0.elapsed() >= timeout { return false; }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    true
}

/// Stores moved aside since the UI last asked (original path, backup path).
static QUARANTINED: std::sync::Mutex<Vec<(std::path::PathBuf, std::path::PathBuf)>> =
    std::sync::Mutex::new(Vec::new());

/// Move an unparsable store aside (`name.bad-<unix>`) so the user's data is
/// preserved for manual recovery instead of being overwritten by defaults.
/// Returns the backup path on success; the event is also queued for the UI
/// (`take_quarantined`) so the user is told rather than just seeing defaults.
pub fn quarantine(path: &Path) -> Option<std::path::PathBuf> {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let name = path.file_name()?.to_string_lossy().into_owned();
    let bad = path.with_file_name(format!("{}.bad-{}", name, ts));
    let moved = std::fs::rename(path, &bad).ok().map(|_| bad.clone());
    if moved.is_some() {
        if let Ok(mut q) = QUARANTINED.lock() { q.push((path.to_path_buf(), bad)); }
    }
    moved
}

/// Read a data store's text. `None` when the file isn't there (a fresh
/// start), and also when it is there but can't be read as text (saved in
/// another encoding by an editor, damaged, locked) — but then it is moved
/// aside first. Loading such a file as "empty" let the next save replace it.
pub fn read_store(path: &Path) -> Option<String> {
    match std::fs::read_to_string(path) {
        Ok(t) => Some(t),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            let bad = quarantine(path);
            log::warn!("{} couldn't be read ({}); preserved as {:?}", path.display(), e, bad);
            None
        }
    }
}

/// Drain quarantine events for display.
pub fn take_quarantined() -> Vec<(std::path::PathBuf, std::path::PathBuf)> {
    QUARANTINED.lock().map(|mut q| std::mem::take(&mut *q)).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_store_that_is_there_but_unreadable_is_moved_aside() {
        let dir = std::env::temp_dir().join(format!("ts_fsx_read_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("store.json");
        assert_eq!(read_store(&p), None, "missing: a fresh start");
        assert!(std::fs::read_dir(&dir).unwrap().next().is_none(), "nothing created for a missing file");
        std::fs::write(&p, "{\"a\":1}").unwrap();
        assert_eq!(read_store(&p).as_deref(), Some("{\"a\":1}"));
        // UTF-16 with a BOM (what Notepad's \"Unicode\" writes): not valid UTF-8.
        std::fs::write(&p, [0xFFu8, 0xFE, b'{', 0, 0xE9, 0xD8, b'}', 0]).unwrap();
        assert_eq!(read_store(&p), None);
        assert!(!p.exists(), "moved aside, so a save can't overwrite it");
        let kept: Vec<_> = std::fs::read_dir(&dir).unwrap().filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with("store.json.bad-")).collect();
        assert_eq!(kept.len(), 1, "the original is preserved");
        let _ = take_quarantined();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_atomic_replaces_and_leaves_no_temp() {
        let dir = std::env::temp_dir().join(format!("ts_fsx_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join("store.json");
        write_atomic(&p, b"one").unwrap();
        write_atomic(&p, b"two").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "two");
        assert!(!dir.join(".store.json.tmp").exists());
        let bad = quarantine(&p).unwrap();
        assert!(!p.exists() && bad.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn background_writes_land_and_the_latest_wins() {
        let dir = std::env::temp_dir().join(format!("ts_fsx_bg_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let a = dir.join("a.json");
        let b = dir.join("b.json");
        for i in 0..50 { write_atomic_later(&a, format!("a{i}").into_bytes()); }
        write_atomic_later(&b, b"bee".to_vec());
        assert!(flush_writes(std::time::Duration::from_secs(10)), "everything queued is written");
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "a49", "the latest write wins");
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "bee");
        assert!(!dir.join(".a.json.tmp").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
