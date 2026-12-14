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

use std::collections::{HashSet, VecDeque};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Condvar, Mutex};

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
    /// What the file says about itself (company / product): a claim, read
    /// here so the UI thread never reads files.
    pub version: Option<crate::core::process_resolver::VersionInfo>,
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

/// At most this many jobs wait. When full, the newest ordinary job is dropped
/// (its caller asks again the next time it sees the file); an urgent job
/// never makes way for an ordinary one.
const MAX_QUEUED: usize = 4096;

#[derive(Debug, Clone, PartialEq)]
struct Job {
    path:   String,
    hash:   bool,
    urgent: bool,
}

/// The worker's queue: ordinary jobs in order, urgent ones (a Windows-folder
/// module a browser-secrets finding is waiting on) in front, in order.
#[derive(Default)]
struct JobQueue {
    jobs:   VecDeque<Job>,
    closed: bool,
}

impl JobQueue {
    /// Queue `job`; returns the path dropped to stay within `MAX_QUEUED`.
    fn push(&mut self, job: Job) -> Option<String> {
        if job.urgent {
            let at = self.jobs.iter().take_while(|j| j.urgent).count();
            self.jobs.insert(at, job);
        } else {
            self.jobs.push_back(job);
        }
        if self.jobs.len() <= MAX_QUEUED { return None; }
        let drop_at = self.jobs.iter().rposition(|j| !j.urgent).unwrap_or(self.jobs.len() - 1);
        self.jobs.remove(drop_at).map(|j| j.path)
    }

    /// Move a queued ordinary job for `path` to the urgent lane.
    fn promote(&mut self, path: &str) -> bool {
        let Some(i) = self.jobs.iter().position(|j| !j.urgent && j.path == path) else { return false };
        let mut j = self.jobs.remove(i).expect("present");
        j.urgent = true;
        self.push(j);
        true
    }

    fn pop(&mut self) -> Option<Job> { self.jobs.pop_front() }
}

type Shared = Arc<(Mutex<JobQueue>, Condvar)>;

/// Fails closed: if the worker thread can't be spawned or has died, requests
/// are verified synchronously (slow, but never left "verifying…" forever —
/// which would keep masquerade detection off for that binary).
pub struct FileIntelWorker {
    queue:    Option<Shared>,
    thread:   Option<std::thread::JoinHandle<()>>,
    rx:       Option<Receiver<FileVerdict>>,
    pending:  HashSet<String>,
    sync_out: Vec<FileVerdict>,
}

impl FileIntelWorker {
    pub fn spawn() -> Self {
        let queue: Shared = Arc::new((Mutex::new(JobQueue::default()), Condvar::new()));
        let (out_tx, out_rx) = mpsc::channel::<FileVerdict>();
        let q = queue.clone();
        let spawned = std::thread::Builder::new()
            .name("file_intel".into())
            .spawn(move || loop {
                let job = {
                    let (m, cv) = &*q;
                    let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
                    loop {
                        if let Some(j) = g.pop() { break Some(j); }
                        if g.closed { break None; }
                        g = cv.wait(g).unwrap_or_else(|e| e.into_inner());
                    }
                };
                let Some(j) = job else { break };
                if out_tx.send(Self::verify(j.path, j.hash)).is_err() { break; }
            });
        match spawned {
            Ok(h) => Self { queue: Some(queue), thread: Some(h), rx: Some(out_rx), pending: HashSet::new(), sync_out: Vec::new() },
            Err(e) => {
                log::error!("file-intel worker could not start ({e}); verifying synchronously");
                Self { queue: None, thread: None, rx: None, pending: HashSet::new(), sync_out: Vec::new() }
            }
        }
    }

    fn verify(path: String, want_hash: bool) -> FileVerdict {
        let meta = file_meta(&path);
        let (signed, signer) = ProcessResolver::check_signature(&path);
        let sha256 = if want_hash { hash::sha256_file(&path) } else { None };
        let motw = provenance::read_motw(&path);
        let created = provenance::created_unix(&path);
        let version = crate::core::process_resolver::version_info(&path);
        FileVerdict { path, signed, signer, sha256, hashed: want_hash, meta, motw, created, version }
    }

    /// The worker, if it is still alive (else requests verify synchronously).
    fn live_queue(&mut self) -> Option<Shared> {
        if self.thread.as_ref().map_or(true, |h| h.is_finished()) {
            if self.queue.is_some() { log::error!("file-intel worker is gone; verifying synchronously"); }
            self.queue = None;
        }
        self.queue.clone()
    }

    fn enqueue(&mut self, path: &str, want_hash: bool, urgent: bool) {
        let Some(q) = self.live_queue() else {
            self.sync_out.push(Self::verify(path.to_string(), want_hash));
            return;
        };
        let (m, cv) = &*q;
        let dropped = m.lock().unwrap_or_else(|e| e.into_inner())
            .push(Job { path: path.to_string(), hash: want_hash, urgent });
        self.pending.insert(path.to_string());
        if let Some(d) = dropped { self.pending.remove(&d); }
        cv.notify_one();
    }

    /// Queue `path` (deduplicated while in flight). `want_hash` also computes
    /// the SHA-256 (only needed when IOC hash feeds are loaded).
    pub fn request(&mut self, path: &str, want_hash: bool) {
        if path.is_empty() || self.pending.contains(path) { return; }
        self.enqueue(path, want_hash, false);
    }

    /// Queue `path` in front of ordinary jobs (or move it there if it is
    /// already waiting): a finding is waiting on this signature (BATCH4 R2).
    pub fn request_urgent(&mut self, path: &str) {
        if path.is_empty() { return; }
        if self.pending.contains(path) {
            if let Some(q) = self.live_queue() {
                q.0.lock().unwrap_or_else(|e| e.into_inner()).promote(path);
            }
            return;
        }
        self.enqueue(path, false, true);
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

impl Drop for FileIntelWorker {
    fn drop(&mut self) {
        if let Some(q) = &self.queue {
            q.0.lock().unwrap_or_else(|e| e.into_inner()).closed = true;
            q.1.notify_all();
        }
    }
}

/// Round 3, R2: urgent jobs go in front (in order), a waiting job can be
/// moved there, and the queue stays bounded without dropping urgent work.
#[cfg(test)]
mod queue_tests {
    use super::*;

    fn job(p: &str, urgent: bool) -> Job { Job { path: p.into(), hash: false, urgent } }

    #[test]
    fn urgent_jobs_go_first_and_the_queue_stays_bounded() {
        let mut q = JobQueue::default();
        for p in ["a", "b", "c"] { assert!(q.push(job(p, false)).is_none()); }
        q.push(job("u1", true));
        q.push(job("u2", true));
        assert!(q.promote("c"));
        assert!(!q.promote("zz"));
        let order: Vec<String> = std::iter::from_fn(|| q.pop()).map(|j| j.path).collect();
        assert_eq!(order, vec!["u1", "u2", "c", "a", "b"]);
        // Full: the newest ordinary job makes way, never an urgent one.
        let mut q = JobQueue::default();
        for i in 0..MAX_QUEUED { q.push(job(&format!("n{i}"), false)); }
        assert_eq!(q.push(job("late", false)).as_deref(), Some("late"));
        assert_eq!(q.push(job("urgent", true)).as_deref(), Some(format!("n{}", MAX_QUEUED - 1).as_str()));
        assert_eq!(q.jobs.len(), MAX_QUEUED);
        assert_eq!(q.pop().map(|j| j.path).as_deref(), Some("urgent"));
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
