//! GeoIP update — opt-in, on the user's click only.
//!
//! Fetches DB-IP's free "Lite" City and ASN databases (licence CC BY 4.0 —
//! the map credits DB-IP whenever they are in use) from download.db-ip.com,
//! unpacks them, and checks each one before ThoughtSlayer uses it: readable,
//! the right kind, and answering a test lookup correctly. Only then is it put
//! in place (older months are removed; the built-in database is never
//! touched). The newest database always wins (`geo::GeoLocator::reload`).
//!
//! Like UPDATE LISTS, this runs only when the user asks: DB-IP sees a
//! download request, nothing else. Lookups always
//! stay on this PC. Windows' own PowerShell does the download and .NET's
//! gzip the unpacking — no extra code to trust.

use std::path::{Path, PathBuf};

use crate::core::geo::{inspect_file, DbInfo};
use crate::utils::proc::quiet_command;

/// About how much is downloaded (City ~60 MB + ASN ~5 MB, compressed).
pub const APPROX_MB: u32 = 65;

/// DB-IP's file names for a month: ("dbip-city-lite-2026-09", "dbip-asn-lite-2026-09").
pub fn names(year: i32, month: u32) -> [String; 2] {
    [format!("dbip-city-lite-{:04}-{:02}", year, month), format!("dbip-asn-lite-{:04}-{:02}", year, month)]
}

pub fn url(name: &str) -> String { format!("https://download.db-ip.com/free/{}.mmdb.gz", name) }

/// This month and the one before (a new month's files appear on the 1st).
pub fn months(now: chrono::DateTime<chrono::Utc>) -> [(i32, u32); 2] {
    use chrono::Datelike;
    let (y, m) = (now.year(), now.month());
    [(y, m), if m == 1 { (y - 1, 12) } else { (y, m - 1) }]
}

/// PowerShell that downloads `url` and unpacks it to `out` (single quotes
/// escaped for a PowerShell single-quoted string).
fn script(url: &str, out: &Path) -> String {
    let q = |s: &str| s.replace('\'', "''");
    let out = out.to_string_lossy();
    format!(
        "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; \
         $gz='{o}.gz'; \
         Invoke-WebRequest -Uri '{u}' -OutFile $gz -UseBasicParsing -TimeoutSec 900; \
         $in=[IO.File]::OpenRead($gz); $dst=[IO.File]::Create('{o}'); \
         $z=New-Object IO.Compression.GZipStream($in,[IO.Compression.CompressionMode]::Decompress); \
         try {{ $z.CopyTo($dst) }} finally {{ $z.Dispose(); $dst.Dispose(); $in.Dispose(); Remove-Item $gz -ErrorAction SilentlyContinue }}",
        u = q(url), o = q(&out))
}

fn fetch(url: &str, out: &Path) -> Result<(), String> {
    let o = quiet_command("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script(url, out)])
        .output().map_err(|e| format!("couldn't start PowerShell: {e}"))?;
    if o.status.success() { Ok(()) } else {
        let err = String::from_utf8_lossy(&o.stderr);
        Err(err.lines().find(|l| !l.trim().is_empty()).unwrap_or("download failed").trim().to_string())
    }
}

/// What an update did.
#[derive(Debug, Clone)]
pub struct Updated {
    pub city: DbInfo,
    pub asn:  DbInfo,
}

/// Download, unpack, check and install both databases into `data_dir`.
/// Blocking (minutes on a slow line) — run it on a worker thread.
pub fn run(data_dir: &Path, now: chrono::DateTime<chrono::Utc>) -> Result<Updated, String> {
    std::fs::create_dir_all(data_dir).map_err(|e| format!("can't write to {}: {e}", data_dir.display()))?;
    let mut last_err = String::new();
    for (y, m) in months(now) {
        let [city_name, asn_name] = names(y, m);
        match install(data_dir, &city_name, true).and_then(|city| install(data_dir, &asn_name, false).map(|asn| (city, asn))) {
            Ok((city, asn)) => {
                prune_other_months(data_dir, &[&city_name, &asn_name]);
                return Ok(Updated { city, asn });
            }
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

fn install(data_dir: &Path, name: &str, city: bool) -> Result<DbInfo, String> {
    let final_path = data_dir.join(format!("{name}.mmdb"));
    if let Ok(info) = inspect_file(&final_path, city) { return Ok(info); } // already here and good
    let part = data_dir.join(format!("{name}.mmdb.part"));
    let _ = std::fs::remove_file(&part);
    fetch(&url(name), &part)?;
    match inspect_file(&part, city) {
        Ok(_) => {
            std::fs::rename(&part, &final_path).map_err(|e| format!("couldn't put {name} in place: {e}"))?;
            inspect_file(&final_path, city)
        }
        Err(e) => {
            let _ = std::fs::remove_file(&part);
            Err(format!("{name} failed its check ({e}) \u{2014} not used"))
        }
    }
}

/// Keep only the month just installed (bounded disk). A file still mapped by
/// the running app is removed once it lets go (FILE_SHARE_DELETE).
fn prune_other_months(data_dir: &Path, keep: &[&str]) {
    let Ok(dir) = std::fs::read_dir(data_dir) else { return };
    for e in dir.flatten() {
        let n = e.file_name().to_string_lossy().to_ascii_lowercase();
        let ours = (n.starts_with("dbip-city-lite-") || n.starts_with("dbip-asn-lite-"))
            && (n.ends_with(".mmdb") || n.ends_with(".mmdb.part") || n.ends_with(".mmdb.part.gz"));
        if ours && !keep.iter().any(|k| n.starts_with(&k.to_ascii_lowercase())) {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// One update at a time, off the UI thread.
pub struct GeoUpdater {
    rx: Option<std::sync::mpsc::Receiver<Result<Updated, String>>>,
}

impl GeoUpdater {
    pub fn new() -> Self { Self { rx: None } }
    pub fn busy(&self) -> bool { self.rx.is_some() }

    /// Start an update (ignored while one is running).
    pub fn start(&mut self, data_dir: PathBuf) {
        if self.busy() { return; }
        let (tx, rx) = std::sync::mpsc::channel();
        let ok = std::thread::Builder::new().name("geo_update".into()).spawn(move || {
            let _ = tx.send(run(&data_dir, chrono::Utc::now()));
            crate::utils::wake::wake();
        }).is_ok();
        if ok { self.rx = Some(rx); }
    }

    /// The result, once.
    pub fn poll(&mut self) -> Option<Result<Updated, String>> {
        let r = self.rx.as_ref()?.try_recv().ok()?;
        self.rx = None;
        Some(r)
    }
}

impl Default for GeoUpdater { fn default() -> Self { Self::new() } }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_months_and_urls() {
        assert_eq!(names(2026, 9), ["dbip-city-lite-2026-09".to_string(), "dbip-asn-lite-2026-09".into()]);
        assert_eq!(url("dbip-asn-lite-2026-09"), "https://download.db-ip.com/free/dbip-asn-lite-2026-09.mmdb.gz");
        let t = |s: &str| chrono::DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&chrono::Utc);
        assert_eq!(months(t("2026-09-28T10:00:00Z")), [(2026, 9), (2026, 8)]);
        assert_eq!(months(t("2027-01-01T00:30:00Z")), [(2027, 1), (2026, 12)], "January falls back to December");
    }

    #[test]
    fn script_quotes_paths_and_only_talks_to_db_ip() {
        let s = script(&url("dbip-city-lite-2026-09"), Path::new(r"C:\Users\O'Brien\data\dbip-city-lite-2026-09.mmdb.part"));
        assert!(s.contains("'https://download.db-ip.com/free/dbip-city-lite-2026-09.mmdb.gz'"));
        assert!(s.contains(r"O''Brien"), "a quote in the path can't break out of the string");
        assert!(s.contains("GZipStream") && s.contains("Remove-Item $gz"));
        assert_eq!(s.matches("http").count(), 1, "one address, DB-IP's");
    }

    #[test]
    fn a_bad_download_is_never_installed_and_old_months_go() {
        let dir = std::env::temp_dir().join(format!("ts_geo_update_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // A file that isn't a database fails the check.
        let bogus = dir.join("dbip-city-lite-2026-09.mmdb");
        std::fs::write(&bogus, b"not a database").unwrap();
        assert!(inspect_file(&bogus, true).is_err());
        // Pruning keeps only the months named, and never other files.
        for n in ["dbip-city-lite-2026-08.mmdb", "dbip-asn-lite-2026-08.mmdb", "dbip-asn-lite-2026-09.mmdb",
                  "GeoLite2-City.mmdb", "notes.txt"] {
            std::fs::write(dir.join(n), b"x").unwrap();
        }
        prune_other_months(&dir, &["dbip-city-lite-2026-09", "dbip-asn-lite-2026-09"]);
        let mut left: Vec<String> = std::fs::read_dir(&dir).unwrap().flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        left.sort();
        assert_eq!(left, vec!["GeoLite2-City.mmdb", "dbip-asn-lite-2026-09.mmdb", "dbip-city-lite-2026-09.mmdb", "notes.txt"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
