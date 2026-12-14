//! Offline IP geolocation with zero network exposure.
//!
//! Supports:
//!   1. MaxMind GeoLite2-City.mmdb  — country, city, lat/lon
//!   2. MaxMind GeoLite2-ASN.mmdb   — ASN / organisation name
//!   3. Built-in private/reserved range detection
//!   4. Graceful fallback for unknown IPs (no outbound calls ever)

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::Deserialize;

use crate::core::models::GeoInfo;
use crate::utils::net::{is_private_ip, is_reserved_ip, normalize_ip};

// ── MaxMind deserialization types ──────────────────────────────────

#[derive(Deserialize)]
struct CityRecord<'a> {
    #[serde(borrow)]
    country:            Option<CountryRecord<'a>>,
    #[serde(borrow)]
    registered_country: Option<CountryRecord<'a>>,
    #[serde(borrow)]
    continent:          Option<ContinentRecord<'a>>,
    #[serde(borrow)]
    city:               Option<CityData<'a>>,
    location:           Option<LocationData>,
}

#[derive(Deserialize)]
struct CountryRecord<'a> {
    iso_code: Option<&'a str>,
    names:    Option<HashMap<&'a str, &'a str>>,
    #[serde(default)]
    #[allow(dead_code)] // part of the MaxMind country schema; kept for completeness
    code:     Option<&'a str>,
}

#[derive(Deserialize)]
struct ContinentRecord<'a> {
    code:  Option<&'a str>,
    names: Option<HashMap<&'a str, &'a str>>,
}

#[derive(Deserialize)]
struct CityData<'a> {
    #[serde(borrow)]
    names: Option<HashMap<&'a str, &'a str>>,
}

#[derive(Deserialize)]
struct LocationData {
    latitude:  Option<f64>,
    longitude: Option<f64>,
    /// How far (km) the real location may be from the point — the database's
    /// own confidence (e.g. 20 for a city, 1000 for "somewhere in the US").
    accuracy_radius: Option<u16>,
}

#[derive(Deserialize)]
struct AsnRecord<'a> {
    autonomous_system_number:       Option<u32>,
    autonomous_system_organization: Option<&'a str>,
}

// ── Optionally embedded GeoLite2 databases ─────────────────────────
// Compiled in when build.rs detects rust/data/GeoLite2-*.mmdb files.

#[cfg(embed_city_db)]
static CITY_DB_BYTES: &[u8] = include_bytes!("../../data/GeoLite2-City.mmdb");

#[cfg(embed_asn_db)]
static ASN_DB_BYTES: &[u8] = include_bytes!("../../data/GeoLite2-ASN.mmdb");

// ── Database bytes: never copied ───────────────────────────────────

/// A database's bytes. The embedded copy is read in place from the program
/// image and a file on disk is memory-mapped — either way only the pages a
/// lookup touches are ever loaded, so even a large database costs a few MB of
/// RAM. `Owned` is the fallback when mapping isn't possible.
pub enum DbBytes {
    Static(&'static [u8]),
    Mapped(MappedFile),
    Owned(Vec<u8>),
}

impl AsRef<[u8]> for DbBytes {
    fn as_ref(&self) -> &[u8] {
        match self {
            DbBytes::Static(s) => s,
            DbBytes::Mapped(m) => m.bytes(),
            DbBytes::Owned(v) => v,
        }
    }
}

/// A read-only memory-mapped file (raw Win32, no crate). Opened with
/// FILE_SHARE_DELETE, so an update can still replace or remove the file.
pub struct MappedFile {
    ptr: *const u8,
    len: usize,
    file: isize,
    map: isize,
}

// Read-only view, never written; the handles are only closed in Drop.
unsafe impl Send for MappedFile {}
unsafe impl Sync for MappedFile {}

#[cfg(windows)]
mod win {
    #[link(name = "kernel32")]
    extern "system" {
        pub fn CreateFileW(name: *const u16, access: u32, share: u32, sa: *mut std::ffi::c_void, disposition: u32, flags: u32, template: isize) -> isize;
        pub fn GetFileSizeEx(file: isize, size: *mut i64) -> i32;
        pub fn CreateFileMappingW(file: isize, sa: *const u8, protect: u32, max_hi: u32, max_lo: u32, name: *const u16) -> isize;
        pub fn MapViewOfFile(map: isize, access: u32, off_hi: u32, off_lo: u32, bytes: usize) -> *const u8;
        pub fn UnmapViewOfFile(base: *const u8) -> i32;
        pub fn CloseHandle(h: isize) -> i32;
    }
    pub const GENERIC_READ: u32 = 0x8000_0000;
    pub const FILE_SHARE_READ_DELETE: u32 = 0x1 | 0x4;
    pub const OPEN_EXISTING: u32 = 3;
    pub const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
    pub const PAGE_READONLY: u32 = 0x02;
    pub const FILE_MAP_READ: u32 = 0x0004;
    pub const INVALID: isize = -1;
}

impl MappedFile {
    #[cfg(windows)]
    pub fn open(path: &Path) -> Option<MappedFile> {
        use std::os::windows::ffi::OsStrExt;
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        unsafe {
            let file = win::CreateFileW(wide.as_ptr(), win::GENERIC_READ, win::FILE_SHARE_READ_DELETE,
                std::ptr::null_mut(), win::OPEN_EXISTING, win::FILE_ATTRIBUTE_NORMAL, 0);
            if file == win::INVALID || file == 0 { return None; }
            let mut size: i64 = 0;
            if win::GetFileSizeEx(file, &mut size) == 0 || size <= 0 || size as u64 > usize::MAX as u64 {
                win::CloseHandle(file);
                return None;
            }
            let map = win::CreateFileMappingW(file, std::ptr::null(), win::PAGE_READONLY, 0, 0, std::ptr::null());
            if map == 0 { win::CloseHandle(file); return None; }
            let ptr = win::MapViewOfFile(map, win::FILE_MAP_READ, 0, 0, 0);
            if ptr.is_null() { win::CloseHandle(map); win::CloseHandle(file); return None; }
            Some(MappedFile { ptr, len: size as usize, file, map })
        }
    }

    #[cfg(not(windows))]
    pub fn open(_path: &Path) -> Option<MappedFile> { None }

    pub fn bytes(&self) -> &[u8] {
        // SAFETY: a read-only view of `len` bytes that lives until Drop.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
}

impl Drop for MappedFile {
    fn drop(&mut self) {
        #[cfg(windows)]
        unsafe {
            win::UnmapViewOfFile(self.ptr);
            win::CloseHandle(self.map);
            win::CloseHandle(self.file);
        }
    }
}

type Db = maxminddb::Reader<DbBytes>;

/// Where a database came from and how old it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbInfo {
    /// The database's own type ("GeoLite2-City", "DBIP-City-Lite").
    pub kind:  String,
    /// Build time (UNIX), from its metadata.
    pub built: i64,
    /// None = built into ThoughtSlayer.
    pub path:  Option<PathBuf>,
}

impl DbInfo {
    fn of(db: &Db, path: Option<PathBuf>) -> DbInfo {
        DbInfo { kind: db.metadata.database_type.clone(), built: db.metadata.build_epoch as i64, path }
    }
    fn is_city(&self) -> bool { self.kind.to_ascii_lowercase().contains("city") }
    fn is_asn(&self) -> bool { self.kind.to_ascii_lowercase().contains("asn") }
    /// The visible credit each licence asks for (DB-IP: CC BY 4.0; MaxMind:
    /// the GeoLite2 licence's notice).
    pub fn attribution(&self) -> Option<&'static str> {
        let k = self.kind.to_ascii_lowercase();
        if k.contains("dbip") { Some("IP geolocation by DB-IP.com") }
        else if k.contains("geolite2") { Some("includes GeoLite2 data created by MaxMind, maxmind.com") }
        else { None }
    }
    /// "GeoLite2 City" / "DB-IP City Lite".
    pub fn name(&self) -> String {
        let k = self.kind.to_ascii_lowercase();
        if k.contains("dbip") {
            format!("DB-IP {}", if self.is_city() { "City Lite" } else if self.is_asn() { "ASN Lite" } else { "Lite" })
        } else {
            self.kind.replace('-', " ")
        }
    }
    /// "2026-03-27".
    pub fn date(&self) -> String {
        chrono::DateTime::from_timestamp(self.built, 0).map_or("?".to_string(), |d| d.format("%Y-%m-%d").to_string())
    }
}

/// The newest of each kind among `found` (by the databases' own build time).
fn newest<T>(found: Vec<(T, DbInfo)>) -> (Option<(T, DbInfo)>, Option<(T, DbInfo)>) {
    let (mut city, mut asn): (Option<(T, DbInfo)>, Option<(T, DbInfo)>) = (None, None);
    for (db, info) in found {
        let slot = if info.is_city() { &mut city } else if info.is_asn() { &mut asn } else { continue };
        if slot.as_ref().map_or(true, |(_, i)| info.built > i.built) { *slot = Some((db, info)); }
    }
    (city, asn)
}

fn open_file(path: &Path) -> Option<Db> {
    if let Some(m) = MappedFile::open(path) {
        if let Ok(db) = maxminddb::Reader::from_source(DbBytes::Mapped(m)) { return Some(db); }
    }
    let bytes = std::fs::read(path).ok()?;
    maxminddb::Reader::from_source(DbBytes::Owned(bytes)).ok()
}

/// Check a downloaded database before it is used: readable, of the kind
/// wanted (`city` or `asn`), and answering a probe lookup (Google's resolver
/// 8.8.8.8 → the US / AS15169). Returns its info when it passes.
pub fn inspect_file(path: &Path, city: bool) -> Result<DbInfo, String> {
    let db = open_file(path).ok_or("not a readable MaxMind-format database")?;
    let info = DbInfo::of(&db, Some(path.to_path_buf()));
    if city && !info.is_city() { return Err(format!("expected a City database, got {}", info.kind)); }
    if !city && !info.is_asn() { return Err(format!("expected an ASN database, got {}", info.kind)); }
    let probe: IpAddr = "8.8.8.8".parse().map_err(|_| "probe")?;
    let ok = if city {
        db.lookup::<CityRecord>(probe).ok()
            .and_then(|r| r.country.and_then(|c| c.iso_code.map(|s| s == "US"))).unwrap_or(false)
    } else {
        db.lookup::<AsnRecord>(probe).ok().and_then(|r| r.autonomous_system_number).map_or(false, |n| n == 15169)
    };
    if ok { Ok(info) } else { Err("it doesn't answer a test lookup correctly".into()) }
}

/// Every usable database: the built-in ones and any `.mmdb` in `data_dir`.
/// Opening one reads only its metadata (at the file's end).
fn scan(data_dir: &Path) -> Vec<(Db, DbInfo)> {
    let mut found = Vec::new();
    #[cfg(embed_city_db)]
    if let Ok(db) = maxminddb::Reader::from_source(DbBytes::Static(CITY_DB_BYTES)) {
        let i = DbInfo::of(&db, None);
        found.push((db, i));
    }
    #[cfg(embed_asn_db)]
    if let Ok(db) = maxminddb::Reader::from_source(DbBytes::Static(ASN_DB_BYTES)) {
        let i = DbInfo::of(&db, None);
        found.push((db, i));
    }
    if let Ok(dir) = std::fs::read_dir(data_dir) {
        for e in dir.flatten() {
            let p = e.path();
            if !p.extension().map_or(false, |x| x.eq_ignore_ascii_case("mmdb")) { continue; }
            if let Some(db) = open_file(&p) {
                let i = DbInfo::of(&db, Some(p));
                found.push((db, i));
            }
        }
    }
    found
}

// ── GeoLocator ─────────────────────────────────────────────────────

pub struct GeoLocator {
    cache:          HashMap<String, GeoInfo>,
    city_reader:    Option<Db>,
    asn_reader:     Option<Db>,
    city_info:      Option<DbInfo>,
    asn_info:       Option<DbInfo>,
    data_dir:       PathBuf,
    last_lazy_check: Option<Instant>,
}

impl GeoLocator {
    /// Bound the lookup cache (grew by every distinct IP ever seen). A cleared
    /// entry just costs one more embedded-mmdb lookup.
    pub fn trim_cache(&mut self, max: usize) {
        if self.cache.len() > max { self.cache.clear(); }
    }

    pub fn new(data_dir: &Path) -> Self {
        let mut g = Self {
            cache: HashMap::new(), city_reader: None, asn_reader: None, city_info: None, asn_info: None,
            data_dir: data_dir.to_path_buf(), last_lazy_check: None,
        };
        g.reload();
        g
    }

    /// Pick the newest City and ASN databases again (after an update) and
    /// forget cached lookups. The ones not chosen are closed (unmapped).
    pub fn reload(&mut self) {
        let (city, asn) = newest(scan(&self.data_dir));
        (self.city_reader, self.city_info) = city.map_or((None, None), |(d, i)| (Some(d), Some(i)));
        (self.asn_reader, self.asn_info) = asn.map_or((None, None), |(d, i)| (Some(d), Some(i)));
        self.cache.clear();
    }

    /// The City / ASN databases in use (name, date, where from, credit).
    pub fn city_info(&self) -> Option<&DbInfo> { self.city_info.as_ref() }
    pub fn asn_info(&self) -> Option<&DbInfo> { self.asn_info.as_ref() }

    pub fn has_database(&self) -> bool { self.city_reader.is_some() }
    #[allow(dead_code)] // public API — ASN-DB availability probe
    pub fn has_asn_database(&self) -> bool { self.asn_reader.is_some() }

    /// Return GeoInfo for an IP.  Fully offline, result is cached.
    pub fn lookup(&mut self, ip: &str) -> GeoInfo {
        let norm = normalize_ip(ip);
        if let Some(cached) = self.cache.get(&norm) {
            return cached.clone();
        }

        self.try_lazy_load();

        let geo = self.resolve(&norm);
        self.cache.insert(norm, geo.clone());
        geo
    }

    /// No database yet (a build without the embedded ones, and nothing in
    /// data/): look again at most every 10 s.
    fn try_lazy_load(&mut self) {
        if self.city_reader.is_some() && self.asn_reader.is_some() { return; }
        if self.last_lazy_check.map_or(false, |t| t.elapsed().as_secs_f64() < 10.0) { return; }
        self.last_lazy_check = Some(Instant::now());
        let (city, asn) = newest(scan(&self.data_dir));
        if self.city_reader.is_none() {
            (self.city_reader, self.city_info) = city.map_or((None, None), |(d, i)| (Some(d), Some(i)));
        }
        if self.asn_reader.is_none() {
            (self.asn_reader, self.asn_info) = asn.map_or((None, None), |(d, i)| (Some(d), Some(i)));
        }
    }

    fn resolve(&self, ip: &str) -> GeoInfo {
        // Layer 1: standard library checks
        if let Ok(addr) = ip.parse::<IpAddr>() {
            if addr.is_loopback() {
                return GeoInfo { country_code: "LO".into(), country_name: "Loopback".into(), ..Default::default() };
            }
            if addr.is_multicast() {
                return GeoInfo { country_code: "MC".into(), country_name: "Multicast".into(), ..Default::default() };
            }
            if addr.is_unspecified() {
                return GeoInfo { country_code: "LO".into(), country_name: "Unspecified".into(), ..Default::default() };
            }
            // Link-local detection
            match addr {
                IpAddr::V4(v4) => {
                    if v4.is_link_local() {
                        return GeoInfo { country_code: "LAN".into(), country_name: "Link-Local".into(), ..Default::default() };
                    }
                }
                IpAddr::V6(v6) => {
                    let seg0 = v6.segments()[0];
                    if (seg0 & 0xffc0) == 0xfe80 {
                        return GeoInfo { country_code: "LAN".into(), country_name: "Link-Local".into(), ..Default::default() };
                    }
                }
            }
        }

        // Layer 2: comprehensive CIDR lists
        if is_reserved_ip(ip) {
            return GeoInfo { country_code: "LO".into(), country_name: "Reserved".into(), ..Default::default() };
        }
        if is_private_ip(ip) {
            return GeoInfo { country_code: "LAN".into(), country_name: "Local Network".into(), ..Default::default() };
        }

        // Layer 3: MaxMind DB (only public IPs reach here)
        if self.city_reader.is_some() {
            return self.maxmind_lookup(ip);
        }
        GeoInfo::default()
    }

    fn maxmind_lookup(&self, ip_str: &str) -> GeoInfo {
        let addr: IpAddr = match ip_str.parse() {
            Ok(a) => a,
            Err(_) => return self.asn_only(ip_str),
        };

        let reader = match &self.city_reader {
            Some(r) => r,
            None => return self.asn_only(ip_str),
        };

        let data: CityRecord = match reader.lookup(addr) {
            Ok(d) => d,
            Err(_) => return self.asn_only(ip_str),
        };

        // Fallback chain: country → registered_country → continent
        let (country_code, country_name) = {
            if let Some(ref c) = data.country {
                let code = c.iso_code.unwrap_or("").to_string();
                let name = c.names.as_ref()
                    .and_then(|n| n.get("en"))
                    .unwrap_or(&"")
                    .to_string();
                (code, name)
            } else if let Some(ref c) = data.registered_country {
                let code = c.iso_code.unwrap_or("").to_string();
                let name = c.names.as_ref()
                    .and_then(|n| n.get("en"))
                    .unwrap_or(&"")
                    .to_string();
                (code, name)
            } else if let Some(ref c) = data.continent {
                let code = c.code.unwrap_or("").to_string();
                let name = c.names.as_ref()
                    .and_then(|n| n.get("en"))
                    .unwrap_or(&"")
                    .to_string();
                (code, name)
            } else {
                (String::new(), String::new())
            }
        };

        let city = data.city.as_ref()
            .and_then(|cd| cd.names.as_ref())
            .and_then(|n| n.get("en"))
            .unwrap_or(&"")
            .to_string();

        let (lat, lon) = data.location.as_ref()
            .map(|l| (l.latitude.unwrap_or(0.0), l.longitude.unwrap_or(0.0)))
            .unwrap_or((0.0, 0.0));
        let accuracy_km = data.location.as_ref().and_then(|l| l.accuracy_radius).unwrap_or(0);

        let asn = self.asn_lookup(ip_str);

        GeoInfo {
            country_code,
            country_name,
            city,
            latitude: lat,
            longitude: lon,
            asn,
            accuracy_km,
        }
    }

    fn asn_lookup(&self, ip_str: &str) -> String {
        let reader = match &self.asn_reader {
            Some(r) => r,
            None => return String::new(),
        };
        let addr: IpAddr = match ip_str.parse() {
            Ok(a) => a,
            Err(_) => return String::new(),
        };
        let rec: AsnRecord = match reader.lookup(addr) {
            Ok(d) => d,
            Err(_) => return String::new(),
        };
        match (rec.autonomous_system_number, rec.autonomous_system_organization) {
            (Some(num), Some(org)) => format!("AS{} {}", num, org),
            (Some(num), None) => format!("AS{}", num),
            (None, Some(org)) => org.to_string(),
            _ => String::new(),
        }
    }

    /// The AS number that owns `ip` in the ASN database, if one is loaded.
    pub fn asn_number(&self, ip: &str) -> Option<u32> {
        let addr: IpAddr = normalize_ip(ip).parse().ok()?;
        self.asn_reader.as_ref()?.lookup::<AsnRecord>(addr).ok()?.autonomous_system_number
    }

    fn asn_only(&self, ip_str: &str) -> GeoInfo {
        let asn = self.asn_lookup(ip_str);
        GeoInfo { asn, ..Default::default() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Rough bounding boxes (lat_min, lat_max, lon_min, lon_max) — generous,
    /// only to catch a point plotted in the wrong country (swapped or
    /// mis-parsed coordinates), not to judge precision.
    const BOXES: &[(&str, f64, f64, f64, f64)] = &[
        ("US", 18.0, 72.0, -180.0, -65.0), ("CA", 41.0, 84.0, -142.0, -52.0),
        ("GB", 49.0, 61.0, -9.0, 2.0), ("IE", 51.0, 56.0, -11.0, -5.0),
        ("NL", 50.7, 53.7, 3.3, 7.3), ("DE", 47.0, 55.1, 5.8, 15.1),
        ("FR", 41.0, 51.2, -5.2, 9.6), ("JP", 24.0, 46.0, 122.0, 146.0),
        ("AU", -44.0, -10.0, 112.0, 154.0), ("SG", 1.1, 1.5, 103.6, 104.1),
        ("BR", -34.0, 5.3, -74.0, -34.0), ("IN", 6.0, 36.0, 68.0, 98.0),
        ("SE", 55.0, 69.1, 11.0, 24.2), ("CH", 45.8, 47.9, 5.9, 10.5),
        ("HK", 22.1, 22.6, 113.8, 114.5), ("KR", 33.0, 38.7, 124.5, 131.0),
        ("MU", -20.6, -19.9, 57.2, 57.9), ("ZA", -35.0, -22.0, 16.0, 33.0),
    ];

    fn inside(cc: &str, lat: f64, lon: f64) -> Option<bool> {
        BOXES.iter().find(|b| b.0 == cc).map(|b| lat >= b.1 && lat <= b.2 && lon >= b.3 && lon <= b.4)
    }

    /// Well-known public infrastructure across continents (resolvers, root
    /// servers, registries).
    const REFERENCE: &[&str] = &[
        "8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222", "193.0.14.129", "202.12.27.33",
        "199.7.83.42", "200.160.0.8", "196.216.2.1", "203.119.101.61", "131.107.255.255", "17.253.144.10",
    ];

    #[test]
    fn mapped_files_read_in_place_and_stay_replaceable() {
        let dir = std::env::temp_dir().join(format!("ts_geo_map_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("a.mmdb");
        let data: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&p, &data).unwrap();
        #[cfg(windows)]
        {
            let m = MappedFile::open(&p).expect("maps");
            assert_eq!(m.bytes(), &data[..]);
            // An update can swap the file while it's mapped (FILE_SHARE_DELETE).
            std::fs::rename(&p, dir.join("b.mmdb")).expect("renamable while mapped");
            assert_eq!(m.bytes()[69_999], (69_999 % 251) as u8, "the view stays valid");
            drop(m);
            std::fs::write(dir.join("empty.mmdb"), b"").unwrap();
            assert!(MappedFile::open(&dir.join("empty.mmdb")).is_none());
        }
        assert!(MappedFile::open(&dir.join("missing.mmdb")).is_none());
        assert!(open_file(&dir.join("b.mmdb")).is_none(), "not a database: refused");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_newest_database_of_each_kind_wins() {
        let info = |kind: &str, built: i64| DbInfo { kind: kind.into(), built, path: None };
        let (city, asn) = newest(vec![
            ("old city", info("GeoLite2-City", 100)), ("new city", info("DBIP-City-Lite", 300)),
            ("asn", info("GeoLite2-ASN", 200)), ("other", info("GeoLite2-Country", 999)),
        ]);
        assert_eq!(city.map(|c| c.0), Some("new city"));
        assert_eq!(asn.map(|a| a.0), Some("asn"));
        let d = info("DBIP-City-Lite", 1_788_220_800);
        assert_eq!((d.name().as_str(), d.attribution()), ("DB-IP City Lite", Some("IP geolocation by DB-IP.com")));
        assert_eq!(d.date(), "2026-09-01");
        let g = info("GeoLite2-City", 0);
        assert_eq!(g.name(), "GeoLite2 City");
        assert!(g.attribution().map_or(false, |a| a.contains("MaxMind")), "the GeoLite2 licence's notice");
    }

    #[test]
    fn asn_number_reads_the_database() {
        let g = GeoLocator::new(Path::new("data"));
        if !g.has_asn_database() { return; } // no ASN database in this checkout
        // The soak's rundll32 address (Microsoft), Google's resolver, and no answer for a LAN one.
        assert_eq!(g.asn_number("48.211.4.16"), Some(8075));
        assert_eq!(g.asn_number("::ffff:8.8.8.8"), Some(15169));
        assert_eq!(g.asn_number("192.168.1.1"), None);
        assert_eq!(g.asn_number("not an address"), None);
    }

    #[test]
    fn every_located_point_lies_in_the_country_it_names() {
        let mut g = GeoLocator::new(Path::new("data"));
        if !g.has_database() { return; } // no GeoLite2 in this checkout
        let mut checked = 0;
        for ip in REFERENCE {
            let i = g.lookup(ip);
            if i.latitude == 0.0 && i.longitude == 0.0 { continue; }
            assert!((-90.0..=90.0).contains(&i.latitude) && (-180.0..=180.0).contains(&i.longitude), "{ip}: {i:?}");
            if let Some(ok) = inside(&i.country_code, i.latitude, i.longitude) {
                assert!(ok, "{ip} plotted outside {}: {:.3},{:.3}", i.country_code, i.latitude, i.longitude);
                checked += 1;
            }
        }
        assert!(checked >= 5, "too few reference points resolved ({checked})");
        // Private, loopback and link-local addresses are never placed on the map.
        for ip in ["192.168.1.10", "10.0.0.1", "127.0.0.1", "169.254.1.1", "fe80::1", "::1"] {
            let i = g.lookup(ip);
            assert_eq!((i.latitude, i.longitude), (0.0, 0.0), "{ip}");
        }
    }

    /// Audit: every address in the live connection log — where it is
    /// plotted, how sure the database is (its own accuracy radius), and
    /// whether the point lies in the country it names.
    /// `cargo test --lib geo_audit -- --ignored --nocapture`
    /// (TS_GEO_DIR=<data dir> audits the databases found there — the newest wins.)
    #[test]
    #[ignore]
    fn geo_audit_prints() {
        let dir = std::env::var("TS_GEO_DIR").unwrap_or_else(|_| "data".into());
        let mut g = GeoLocator::new(Path::new(&dir));
        let Some(reader) = g.city_reader.as_ref() else { println!("no City database"); return };
        let built = chrono::DateTime::from_timestamp(reader.metadata.build_epoch as i64, 0)
            .map_or("?".to_string(), |d| d.format("%Y-%m-%d").to_string());
        println!("{} built {}", reader.metadata.database_type, built);
        let radius = |ip: &str| -> Option<u16> { Some(g.resolve(ip).accuracy_km).filter(|&r| r > 0) };
        let mut ips: Vec<String> = REFERENCE.iter().map(|s| s.to_string()).collect();
        for f in ["target/release/data/thoughtslayer_state.json", "target/debug/data/thoughtslayer_state.json"] {
            let Ok(t) = std::fs::read_to_string(f) else { continue };
            for part in t.split("\"remote_addr\":\"").skip(1) {
                let ip = part.split('"').next().unwrap_or("");
                if !ip.is_empty() && !ips.iter().any(|x| x == ip) { ips.push(ip.to_string()); }
            }
        }
        let radii: Vec<Option<u16>> = ips.iter().map(|ip| radius(ip)).collect();
        let (mut placed, mut country_only, mut outside, mut unknown_box) = (0, 0, 0, 0);
        let mut by_radius: std::collections::BTreeMap<u16, usize> = std::collections::BTreeMap::new();
        for (ip, rad) in ips.iter().zip(radii) {
            let i = g.lookup(ip);
            if i.latitude == 0.0 && i.longitude == 0.0 { continue; }
            placed += 1;
            if i.city.is_empty() { country_only += 1; }
            if let Some(r) = rad { *by_radius.entry(r).or_default() += 1; }
            let verdict = match inside(&i.country_code, i.latitude, i.longitude) {
                Some(true) => "ok",
                Some(false) => { outside += 1; "OUTSIDE ITS COUNTRY" }
                None => { unknown_box += 1; "(no box)" }
            };
            println!("{:<40} {:<3} {:<22} {:>9.4},{:>10.4}  \u{00B1}{:>4} km  {:<14} {}",
                ip, i.country_code, i.city.chars().take(22).collect::<String>(), i.latitude, i.longitude,
                rad.map_or("?".into(), |r| r.to_string()), verdict, i.asn.chars().take(34).collect::<String>());
        }
        println!("\n{} placed, {} country-only (no city), {} outside their country, {} without a box to check",
            placed, country_only, outside, unknown_box);
        println!("accuracy radius (km) \u{2192} count: {:?}", by_radius);
    }
}
