//! Background executable verification: Authenticode signature (embedded or
//! catalog, via `ProcessResolver::check_signature`) and, when IOC hash feeds
//! are loaded, the file's SHA-256.
//!
//! Both read the whole binary — WinVerifyTrust hashes the PE, and
//! `sha256_file` streams up to 128 MiB — and they used to run on the UI thread
//! inside `process_sniffer` the first time each executable was seen, stalling
//! the window for the duration (seconds for a large game or IDE binary).
//! Paths are now queued here; the app applies each verdict when it lands and
//! re-runs the checks that depend on it (masquerade, IOC hash). Results are
//! cached by the caller, so each binary is verified at most once per session.

use std::collections::HashSet;
use std::sync::mpsc::{self, Receiver, Sender};

use crate::core::process_resolver::ProcessResolver;
use crate::core::provenance::{self, Motw};
use crate::utils::hash;

/// One finished verification.
#[derive(Debug, Clone)]
pub struct FileVerdict {
    pub path:   String,
    pub signed: bool,
    pub signer: String,
    /// SHA-256 hex if it was requested and the file could be read.
    pub sha256: Option<String>,
    /// Whether a hash was requested for this job.
    pub hashed: bool,
    /// `file_meta` taken just before verifying — if the file later reports
    /// different metadata, the cached verdict is stale (the binary changed).
    pub meta:   Option<(u64, u64)>,
    /// Mark-of-the-Web (where the file was downloaded from), if any — read
    /// with every verification: one tiny stream read (INTELLIGENCE_BATCH2 D1).
    pub motw:    Option<Motw>,
    /// File creation time (UNIX seconds), for "downloaded N minutes ago".
    pub created: Option<f64>,
}

/// (size in bytes, last-write time in ns since the UNIX epoch) — a cheap
/// "has this file changed?" fingerprint (one metadata query, no read).
pub fn file_meta(path: &str) -> Option<(u64, u64)> {
    let m = std::fs::metadata(path).ok()?;
    let mtime = m.modified().ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    Some((m.len(), mtime))
}

/// Fails closed: if the worker thread can't be spawned or has died, requests
/// are verified synchronously (slow, but never left "verifying…" forever —
/// which would keep masquerade detection off for that binary).
pub struct FileIntelWorker {
    tx:       Option<Sender<(String, bool)>>,
    rx:       Option<Receiver<FileVerdict>>,
    pending:  HashSet<String>,
    sync_out: Vec<FileVerdict>,
}

impl FileIntelWorker {
    pub fn spawn() -> Self {
        let (job_tx, job_rx) = mpsc::channel::<(String, bool)>();
        let (out_tx, out_rx) = mpsc::channel::<FileVerdict>();
        let spawned = std::thread::Builder::new()
            .name("file_intel".into())
            .spawn(move || {
                for (path, want_hash) in job_rx {
                    if out_tx.send(Self::verify(path, want_hash)).is_err() { break; }
                }
            });
        match spawned {
            Ok(_) => Self { tx: Some(job_tx), rx: Some(out_rx), pending: HashSet::new(), sync_out: Vec::new() },
            Err(e) => {
                log::error!("file-intel worker could not start ({e}); verifying synchronously");
                Self { tx: None, rx: None, pending: HashSet::new(), sync_out: Vec::new() }
            }
        }
    }

    fn verify(path: String, want_hash: bool) -> FileVerdict {
        let meta = file_meta(&path);
        let (signed, signer) = ProcessResolver::check_signature(&path);
        let sha256 = if want_hash { hash::sha256_file(&path) } else { None };
        let motw = provenance::read_motw(&path);
        let created = provenance::created_unix(&path);
        FileVerdict { path, signed, signer, sha256, hashed: want_hash, meta, motw, created }
    }

    /// Queue `path` (deduplicated while in flight). `want_hash` also computes
    /// the SHA-256 (only needed when IOC hash feeds are loaded).
    pub fn request(&mut self, path: &str, want_hash: bool) {
        if path.is_empty() || self.pending.contains(path) { return; }
        if let Some(tx) = &self.tx {
            if tx.send((path.to_string(), want_hash)).is_ok() {
                self.pending.insert(path.to_string());
                return;
            }
            log::error!("file-intel worker is gone; verifying synchronously");
            self.tx = None;
        }
        self.sync_out.push(Self::verify(path.to_string(), want_hash));
    }

    pub fn is_pending(&self, path: &str) -> bool { self.pending.contains(path) }

    /// Finished verdicts since the last call (non-blocking).
    pub fn drain(&mut self) -> Vec<FileVerdict> {
        let mut out = std::mem::take(&mut self.sync_out);
        if let Some(rx) = &self.rx {
            while let Ok(v) = rx.try_recv() {
                self.pending.remove(&v.path);
                out.push(v);
            }
        }
        out
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn verifies_off_thread_and_hashes_on_request() {
        let sys = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let p = format!(r"{}\System32\cmd.exe", sys);
        let mut w = FileIntelWorker::spawn();
        w.request(&p, true);
        w.request(&p, true); // deduplicated while pending
        assert!(w.is_pending(&p));
        let mut got = Vec::new();
        for _ in 0..500 {
            got.extend(w.drain());
            if !got.is_empty() { break; }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(got.len(), 1);
        assert!(got[0].signed, "cmd.exe is catalog-signed");
        assert_eq!(got[0].sha256.as_ref().map(|h| h.len()), Some(64));
        assert_eq!(got[0].meta, file_meta(&p), "metadata captured with the verdict");
        assert!(!w.is_pending(&p));
    }

    #[test]
    fn file_meta_changes_when_the_file_does() {
        let p = std::env::temp_dir().join(format!("ts_meta_{}.bin", std::process::id()));
        std::fs::write(&p, b"one").unwrap();
        let a = file_meta(p.to_str().unwrap()).unwrap();
        std::fs::write(&p, b"three").unwrap();
        let b = file_meta(p.to_str().unwrap()).unwrap();
        assert_ne!(a, b, "size differs");
        assert!(file_meta(r"C:\definitely\missing\here.exe").is_none());
        let _ = std::fs::remove_file(&p);
    }
}
