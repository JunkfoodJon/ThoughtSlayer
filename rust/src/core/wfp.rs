//! Block filters written straight into the Windows Filtering Platform
//! (INTELLIGENCE_BATCH5_PLAN A-5). No driver: user-mode `fwpuclnt.dll`.
//!
//! Everything sits under ThoughtSlayer's own provider and sublayer, and each
//! filter is named like the netsh rule it replaces, so the rule viewer, the
//! undo and "remove all" read one list (`core::firewall`).
//!
//! Two lifetimes:
//! - `Life::Session` (automatic blocks): added in a *dynamic* session, so
//!   Windows removes them when this process ends, however it ends. An
//!   automatic mistake can't outlive the program that made it.
//! - `Life::Persistent` (the user's own blocks): stay until lifted.
//!
//! These filters don't appear in Windows Defender Firewall's window.
//!
//! Struct layouts were proven with a C probe against the 10.0.26100 SDK
//! (sizes and offsets in the tests below).

use std::net::IpAddr;

/// How long a block lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Life {
    /// Until this process ends.
    Session,
    /// Until it is deleted.
    Persistent,
}

/// One block: a direction, and an address and/or a program.
#[derive(Debug, Clone, Copy)]
pub struct Spec<'a> {
    pub name:     &'a str,
    pub outbound: bool,
    pub ip:       Option<IpAddr>,
    pub program:  Option<&'a str>,
}

/// Who added a filter, by the provider it names. Any administrator can name
/// any provider, so this describes a filter; it never excuses one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Maker {
    WindowsFirewall,
    /// Windows Service Hardening's provider.
    ServiceHardening,
    Named(String),
    Unnamed,
}

/// An enabled block filter that names a program, whoever added it
/// (`core::muzzle`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramFilter {
    /// The program as the engine holds it: a device path.
    pub app:      String,
    pub name:     String,
    pub maker:    Maker,
    /// Under our own provider.
    pub ours:     bool,
    /// On outgoing connections.
    pub outbound: bool,
    /// Further conditions narrow it (an address, a port, an account…).
    pub narrowed: bool,
    /// Scoped to one account or service as well.
    pub account:  bool,
    pub lasting:  bool,
}

/// What `add` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Added {
    New,
    /// A session block was asked for where a lasting one of the same name is
    /// already in force: it was left alone. (Replacing it would have ended
    /// your block when the app closed.)
    AlreadyLasting,
}

/// Which existing filters of a name a new block replaces, given each one's
/// `(id, lasting)`. None = add nothing: a lasting block must not give way to a
/// session one.
fn replaced(old: &[(u64, bool)], life: Life) -> Option<Vec<u64>> {
    if life == Life::Session && old.iter().any(|(_, lasting)| *lasting) { return None; }
    Some(old.iter().map(|(id, _)| *id).collect())
}

#[cfg(windows)]
pub use imp::{add, delete, delete_many, names, program_filters, remove_foundation};

#[cfg(not(windows))]
pub fn add(_: &Spec, _: Life) -> Result<Added, String> { Err("needs Windows".into()) }
#[cfg(not(windows))]
pub fn delete(_: &str) -> Result<usize, String> { Err("needs Windows".into()) }
#[cfg(not(windows))]
pub fn delete_many(_: &[String]) -> Result<usize, String> { Err("needs Windows".into()) }
#[cfg(not(windows))]
pub fn names() -> Result<Vec<String>, String> { Err("needs Windows".into()) }
#[cfg(not(windows))]
pub fn remove_foundation() -> Result<(), String> { Err("needs Windows".into()) }
#[cfg(not(windows))]
pub fn program_filters() -> Result<Vec<ProgramFilter>, String> { Err("needs Windows".into()) }

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use std::sync::Mutex;

    #[repr(C)]
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(super) struct Guid { d1: u32, d2: u16, d3: u16, d4: [u8; 8] }

    const fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> Guid { Guid { d1, d2, d3, d4 } }

    const PROVIDER: Guid = guid(0x6d1f2c9a, 0x4b7e, 0x4a51, [0x9e, 0x3c, 0x21, 0x5a, 0x7f, 0x0b, 0xd4, 0x18]);
    const SUBLAYER: Guid = guid(0x2b8e57f3, 0x9c04, 0x4d6b, [0xa1, 0x7d, 0x64, 0x32, 0xe9, 0x5c, 0x0f, 0x86]);

    // Printed by the probe from fwpmu.h.
    const CONNECT_V4: Guid = guid(0xC38D57D1, 0x05A7, 0x4C33, [0x90, 0x4F, 0x7F, 0xBC, 0xEE, 0xE6, 0x0E, 0x82]);
    const CONNECT_V6: Guid = guid(0x4A72393B, 0x319F, 0x44BC, [0x84, 0xC3, 0xBA, 0x54, 0xDC, 0xB3, 0xB6, 0xB4]);
    const ACCEPT_V4: Guid = guid(0xE1CD9FE7, 0xF4B5, 0x4273, [0x96, 0xC0, 0x59, 0x2E, 0x48, 0x7B, 0x86, 0x50]);
    const ACCEPT_V6: Guid = guid(0xA3B42C97, 0x9F04, 0x4672, [0xB8, 0x7E, 0xCE, 0xE9, 0xC4, 0x83, 0x25, 0x7F]);
    const COND_REMOTE_ADDRESS: Guid = guid(0xB235AE9A, 0x1D64, 0x49B8, [0xA4, 0x4C, 0x5F, 0xF3, 0xD9, 0x09, 0x50, 0x45]);
    const COND_APP_ID: Guid = guid(0xD78E1E87, 0x8644, 0x4EA5, [0x94, 0x37, 0xD8, 0x09, 0xEC, 0xEF, 0xC9, 0x71]);

    // fwpmu.h: FWPM_CONDITION_ALE_USER_ID, FWPM_PROVIDER_MPSSVC_WF / _WSH.
    const COND_USER_ID: Guid = guid(0xAF043A0A, 0xB34D, 0x4F86, [0x97, 0x9C, 0xC9, 0x03, 0x71, 0xAF, 0x6E, 0x66]);
    const PROVIDER_FIREWALL: Guid = guid(0xDECC16CA, 0x3F33, 0x4346, [0xBE, 0x1E, 0x8F, 0xB4, 0xAE, 0x0F, 0x3D, 0x62]);
    const PROVIDER_HARDENING: Guid = guid(0x4B153735, 0x1049, 0x4480, [0xAA, 0xB4, 0xD1, 0xB9, 0xBD, 0xC0, 0x37, 0x10]);

    const ACTION_BLOCK: u32 = 0x1001;
    const FLAG_DISABLED: u32 = 0x20;
    const MATCH_EQUAL: u32 = 0;
    const UINT32: u32 = 3;
    const BYTE_ARRAY16: u32 = 0xB;
    const BYTE_BLOB_TYPE: u32 = 0xC;
    const FLAG_PERSISTENT: u32 = 1;
    const SESSION_DYNAMIC: u32 = 1;
    const E_ALREADY_EXISTS: u32 = 0x8032_0009;
    const RPC_C_AUTHN_WINNT: u32 = 10;
    /// Our sublayer's weight. A block in any sublayer wins over a permit, so
    /// this only orders us against other blockers.
    const SUBLAYER_WEIGHT: u16 = 0x8000;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct DisplayData { name: *const u16, description: *const u16 }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct ByteBlob { size: u32, data: *mut u8 }

    #[repr(C)]
    pub(super) struct Session {
        key: Guid, display: DisplayData, flags: u32, txn_wait_ms: u32,
        process_id: u32, sid: *mut c_void, username: *const u16, kernel_mode: i32,
    }

    #[repr(C)]
    pub(super) struct Provider {
        key: Guid, display: DisplayData, flags: u32, data: ByteBlob, service_name: *const u16,
    }

    #[repr(C)]
    pub(super) struct SubLayer {
        key: Guid, display: DisplayData, flags: u32, provider: *const Guid, data: ByteBlob, weight: u16,
    }

    /// FWP_VALUE0 / FWP_CONDITION_VALUE0: a type and an 8-byte union.
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct Value { kind: u32, v: u64 }

    #[repr(C)]
    pub(super) struct Condition { field: Guid, match_type: u32, value: Value }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct Action { kind: u32, filter_type: Guid }

    #[repr(C)]
    pub(super) struct Filter {
        key: Guid, display: DisplayData, flags: u32, provider: *const Guid, data: ByteBlob,
        layer: Guid, sublayer: Guid, weight: Value, num_conditions: u32, conditions: *const Condition,
        action: Action, context: [u64; 2], reserved: *mut Guid, id: u64, effective_weight: Value,
    }

    #[link(name = "fwpuclnt")]
    extern "system" {
        fn FwpmEngineOpen0(server: *const u16, authn: u32, identity: *const c_void, session: *const Session, handle: *mut isize) -> u32;
        fn FwpmEngineClose0(handle: isize) -> u32;
        fn FwpmProviderAdd0(h: isize, p: *const Provider, sd: *const c_void) -> u32;
        fn FwpmSubLayerAdd0(h: isize, s: *const SubLayer, sd: *const c_void) -> u32;
        fn FwpmProviderDeleteByKey0(h: isize, key: *const Guid) -> u32;
        fn FwpmProviderGetByKey0(h: isize, key: *const Guid, p: *mut *mut Provider) -> u32;
        fn FwpmSubLayerDeleteByKey0(h: isize, key: *const Guid) -> u32;
        fn FwpmFilterAdd0(h: isize, f: *const Filter, sd: *const c_void, id: *mut u64) -> u32;
        fn FwpmFilterDeleteById0(h: isize, id: u64) -> u32;
        fn FwpmFilterCreateEnumHandle0(h: isize, template: *const c_void, eh: *mut isize) -> u32;
        fn FwpmFilterEnum0(h: isize, eh: isize, wanted: u32, entries: *mut *mut *mut Filter, got: *mut u32) -> u32;
        fn FwpmFilterDestroyEnumHandle0(h: isize, eh: isize) -> u32;
        fn FwpmGetAppIdFromFileName0(path: *const u16, app_id: *mut *mut ByteBlob) -> u32;
        fn FwpmFreeMemory0(p: *mut *mut c_void);
        fn FwpmTransactionBegin0(h: isize, flags: u32) -> u32;
        fn FwpmTransactionCommit0(h: isize) -> u32;
        fn FwpmTransactionAbort0(h: isize) -> u32;
    }

    fn wide(s: &str) -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() }

    fn explain(what: &str, code: u32) -> String {
        match code {
            5 => format!("{what}: access denied \u{2014} run as administrator"),
            c => format!("{what}: error 0x{c:08X}"),
        }
    }

    /// The two sessions, opened once and kept for the life of the process
    /// (closing the dynamic one removes its filters).
    #[derive(Clone, Copy)]
    struct Engines { keep: isize, session: isize }

    static ENGINES: Mutex<Option<Engines>> = Mutex::new(None);
    /// One change or listing at a time: the sessions are shared by the worker
    /// and the list refresh, and a transaction belongs to its session.
    static OPS: Mutex<()> = Mutex::new(());

    fn one_at_a_time() -> std::sync::MutexGuard<'static, ()> { OPS.lock().unwrap_or_else(|e| e.into_inner()) }

    unsafe fn open(dynamic: bool) -> Result<isize, String> {
        let name = wide("ThoughtSlayer");
        let session = Session {
            key: guid(0, 0, 0, [0; 8]),
            display: DisplayData { name: name.as_ptr(), description: null() },
            flags: if dynamic { SESSION_DYNAMIC } else { 0 },
            txn_wait_ms: 5_000, process_id: 0, sid: null_mut(), username: null(), kernel_mode: 0,
        };
        let mut h = 0isize;
        match FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut h) {
            0 => Ok(h),
            c => Err(explain("couldn't open the filtering engine", c)),
        }
    }

    /// Our provider and sublayer (persistent, so persistent filters can
    /// refer to them). Already there is fine.
    unsafe fn foundation(h: isize) -> Result<(), String> {
        let name = wide("ThoughtSlayer");
        let about = wide("Blocks made by ThoughtSlayer");
        let display = DisplayData { name: name.as_ptr(), description: about.as_ptr() };
        let empty = ByteBlob { size: 0, data: null_mut() };
        let p = Provider { key: PROVIDER, display, flags: FLAG_PERSISTENT, data: empty, service_name: null() };
        match FwpmProviderAdd0(h, &p, null()) { 0 | E_ALREADY_EXISTS => {} c => return Err(explain("couldn't register with the filtering engine", c)) }
        let s = SubLayer { key: SUBLAYER, display, flags: FLAG_PERSISTENT, provider: &PROVIDER, data: empty, weight: SUBLAYER_WEIGHT };
        match FwpmSubLayerAdd0(h, &s, null()) { 0 | E_ALREADY_EXISTS => Ok(()), c => Err(explain("couldn't add our filter sublayer", c)) }
    }

    fn engines() -> Result<Engines, String> {
        let mut g = ENGINES.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = *g { return Ok(e); }
        let e = unsafe {
            let keep = open(false)?;
            let session = match open(true) { Ok(s) => s, Err(e) => { FwpmEngineClose0(keep); return Err(e) } };
            Engines { keep, session }
        };
        *g = Some(e);
        Ok(e)
    }

    /// The bytes a condition points at, kept alive until the filter is added.
    enum Held { Nothing, V6(#[allow(dead_code)] Box<[u8; 16]>) }

    fn address_condition(ip: IpAddr) -> (Condition, Held) {
        match ip {
            // IPv4 addresses are given in host byte order.
            IpAddr::V4(a) => (Condition { field: COND_REMOTE_ADDRESS, match_type: MATCH_EQUAL,
                value: Value { kind: UINT32, v: u32::from(a) as u64 } }, Held::Nothing),
            IpAddr::V6(a) => {
                let b = Box::new(a.octets());
                let p = b.as_ptr() as u64;
                (Condition { field: COND_REMOTE_ADDRESS, match_type: MATCH_EQUAL, value: Value { kind: BYTE_ARRAY16, v: p } }, Held::V6(b))
            }
        }
    }

    fn layers(spec: &Spec) -> &'static [Guid] {
        match (spec.outbound, spec.ip) {
            (true, Some(IpAddr::V4(_))) => &[CONNECT_V4],
            (true, Some(IpAddr::V6(_))) => &[CONNECT_V6],
            (false, Some(IpAddr::V4(_))) => &[ACCEPT_V4],
            (false, Some(IpAddr::V6(_))) => &[ACCEPT_V6],
            (true, None) => &[CONNECT_V4, CONNECT_V6],
            (false, None) => &[ACCEPT_V4, ACCEPT_V6],
        }
    }

    /// Add the block. It is all or nothing across IPv4 and IPv6. An older
    /// block of the same name is removed only once the new one is in, so the
    /// address is never open in between (nor if adding fails).
    pub fn add(spec: &Spec, life: Life) -> Result<Added, String> {
        // A filter with no condition would block the whole PC.
        if spec.ip.is_none() && spec.program.is_none() { return Err("a block needs an address or a program".into()); }
        let e = engines()?;
        let _one = one_at_a_time();
        unsafe {
            foundation(e.keep)?;
            let same: Vec<(u64, bool)> = ours(e.keep)?.into_iter().filter(|f| f.name.eq_ignore_ascii_case(spec.name))
                .map(|f| (f.id, f.lasting)).collect();
            let Some(old) = replaced(&same, life) else { return Ok(Added::AlreadyLasting) };
            let h = if life == Life::Session { e.session } else { e.keep };
            let mut app: *mut ByteBlob = null_mut();
            if let Some(p) = spec.program {
                let w = wide(p);
                let c = FwpmGetAppIdFromFileName0(w.as_ptr(), &mut app);
                if c != 0 { return Err(explain("Windows couldn't identify the program file", c)); }
            }
            let mut conditions = Vec::with_capacity(2);
            let mut held = Held::Nothing;
            if let Some(ip) = spec.ip { let (c, h) = address_condition(ip); conditions.push(c); held = h; }
            if !app.is_null() {
                conditions.push(Condition { field: COND_APP_ID, match_type: MATCH_EQUAL, value: Value { kind: BYTE_BLOB_TYPE, v: app as u64 } });
            }
            let name = wide(spec.name);
            let about = wide("ThoughtSlayer block");
            let result = (|| {
                match FwpmTransactionBegin0(h, 0) { 0 => {} c => return Err(explain("couldn't start the change", c)) }
                for layer in layers(spec) {
                    let f = Filter {
                        key: guid(0, 0, 0, [0; 8]),
                        display: DisplayData { name: name.as_ptr(), description: about.as_ptr() },
                        flags: if life == Life::Persistent { FLAG_PERSISTENT } else { 0 },
                        provider: &PROVIDER,
                        data: ByteBlob { size: 0, data: null_mut() },
                        layer: *layer,
                        sublayer: SUBLAYER,
                        weight: Value { kind: 0, v: 0 },
                        num_conditions: conditions.len() as u32,
                        conditions: conditions.as_ptr(),
                        action: Action { kind: ACTION_BLOCK, filter_type: guid(0, 0, 0, [0; 8]) },
                        context: [0; 2],
                        reserved: null_mut(),
                        id: 0,
                        effective_weight: Value { kind: 0, v: 0 },
                    };
                    let mut id = 0u64;
                    let c = FwpmFilterAdd0(h, &f, null(), &mut id);
                    if c != 0 { FwpmTransactionAbort0(h); return Err(explain("couldn't add the filter", c)); }
                }
                match FwpmTransactionCommit0(h) { 0 => Ok(()), c => { FwpmTransactionAbort0(h); Err(explain("couldn't save the filter", c)) } }
            })();
            if !app.is_null() { let mut p = app as *mut c_void; FwpmFreeMemory0(&mut p); }
            drop(held);
            result?;
            // A leftover older copy only blocks the same thing twice.
            for id in old { let _ = delete_id(e, id); }
            Ok(Added::New)
        }
    }

    /// A filter under our provider.
    struct Own { id: u64, lasting: bool, name: String }

    /// Show `each` every filter on the machine.
    unsafe fn every_filter(h: isize, mut each: impl FnMut(&Filter)) -> Result<(), String> {
        let mut eh = 0isize;
        match FwpmFilterCreateEnumHandle0(h, null(), &mut eh) { 0 => {} c => return Err(explain("couldn't read the filter list", c)) }
        let result = loop {
            let mut entries: *mut *mut Filter = null_mut();
            let mut got = 0u32;
            let c = FwpmFilterEnum0(h, eh, 256, &mut entries, &mut got);
            if c != 0 { break Err(explain("couldn't read the filter list", c)); }
            for i in 0..got as usize { each(&**entries.add(i)); }
            if !entries.is_null() { let mut p = entries as *mut c_void; FwpmFreeMemory0(&mut p); }
            if got < 256 { break Ok(()); }
        };
        FwpmFilterDestroyEnumHandle0(h, eh);
        result
    }

    /// A NUL-terminated name, bounded.
    unsafe fn text(p: *const u16) -> String {
        if p.is_null() { return String::new(); }
        let mut n = 0;
        while n < 512 && *p.add(n) != 0 { n += 1; }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    }

    /// Every filter under our provider.
    unsafe fn ours(h: isize) -> Result<Vec<Own>, String> {
        let mut out = Vec::new();
        every_filter(h, |f| {
            if f.provider.is_null() || *f.provider != PROVIDER || f.display.name.is_null() { return; }
            out.push(Own { id: f.id, lasting: f.flags & FLAG_PERSISTENT != 0, name: text(f.display.name) });
        })?;
        Ok(out)
    }

    unsafe fn provider_name(h: isize, key: &Guid) -> Option<String> {
        let mut p: *mut Provider = null_mut();
        if FwpmProviderGetByKey0(h, key, &mut p) != 0 || p.is_null() { return None; }
        let name = text((*p).display.name);
        let mut held = p as *mut c_void;
        FwpmFreeMemory0(&mut held);
        Some(name).filter(|n| !n.trim().is_empty() && !n.starts_with('@'))
    }

    /// The program a filter names, if it blocks and names one.
    unsafe fn blocked_program(f: &Filter) -> Option<(String, bool, bool)> {
        if f.action.kind != ACTION_BLOCK || f.flags & FLAG_DISABLED != 0 || f.conditions.is_null() { return None; }
        let conditions = std::slice::from_raw_parts(f.conditions, f.num_conditions as usize);
        let mut app = None;
        for c in conditions {
            if c.field != COND_APP_ID || c.match_type != MATCH_EQUAL || c.value.kind != BYTE_BLOB_TYPE { continue; }
            let blob = c.value.v as *const ByteBlob;
            if blob.is_null() || (*blob).data.is_null() { continue; }
            // UTF-16 bytes with a trailing NUL; bounded, and read bytewise.
            let bytes = std::slice::from_raw_parts((*blob).data, ((*blob).size as usize).min(2048));
            let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&u| u != 0).collect();
            app = Some(String::from_utf16_lossy(&units));
        }
        let narrowed = conditions.iter().any(|c| c.field != COND_APP_ID);
        let account = conditions.iter().any(|c| c.field == COND_USER_ID);
        app.filter(|a| !a.is_empty()).map(|a| (a, narrowed, account))
    }

    /// Every enabled block filter that names a program.
    pub fn program_filters() -> Result<Vec<ProgramFilter>, String> {
        let e = engines()?;
        let _one = one_at_a_time();
        let mut found: Vec<(ProgramFilter, Option<Guid>)> = Vec::new();
        unsafe {
            every_filter(e.keep, |f| {
                let Some((app, narrowed, account)) = blocked_program(f) else { return };
                let provider = (!f.provider.is_null()).then(|| *f.provider);
                found.push((ProgramFilter {
                    app, narrowed, account, name: text(f.display.name),
                    maker: Maker::Unnamed,
                    ours: provider == Some(PROVIDER),
                    outbound: f.layer == CONNECT_V4 || f.layer == CONNECT_V6,
                    lasting: f.flags & FLAG_PERSISTENT != 0,
                }, provider));
            })?;
            // Names looked up once the listing is closed.
            for (filter, provider) in found.iter_mut() {
                filter.maker = match provider {
                    Some(k) if *k == PROVIDER_FIREWALL => Maker::WindowsFirewall,
                    Some(k) if *k == PROVIDER_HARDENING => Maker::ServiceHardening,
                    Some(k) => provider_name(e.keep, k).map_or(Maker::Unnamed, Maker::Named),
                    None => Maker::Unnamed,
                };
            }
        }
        Ok(found.into_iter().map(|(f, _)| f).collect())
    }

    /// Names of our filters (one per name, however many layers it spans).
    pub fn names() -> Result<Vec<String>, String> {
        let e = engines()?;
        let _one = one_at_a_time();
        let mut v: Vec<String> = unsafe { ours(e.keep)? }.into_iter().map(|f| f.name).collect();
        v.sort();
        v.dedup();
        Ok(v)
    }

    unsafe fn delete_id(e: Engines, id: u64) -> Result<(), String> {
        // A session filter can only be removed by the session that made it.
        if FwpmFilterDeleteById0(e.session, id) == 0 { return Ok(()); }
        match FwpmFilterDeleteById0(e.keep, id) { 0 => Ok(()), c => Err(explain("couldn't remove the filter", c)) }
    }

    /// Delete every filter of this name. Returns how many there were.
    pub fn delete(name: &str) -> Result<usize, String> {
        delete_where(|n| n.eq_ignore_ascii_case(name))
    }

    /// Delete every filter bearing any of these names, reading the list once.
    pub fn delete_many(names: &[String]) -> Result<usize, String> {
        delete_where(|n| names.iter().any(|x| x.eq_ignore_ascii_case(n)))
    }

    /// Every match is tried; the first refusal is what is reported.
    fn delete_where(wanted: impl Fn(&str) -> bool) -> Result<usize, String> {
        let e = engines()?;
        let _one = one_at_a_time();
        unsafe {
            let ids: Vec<u64> = ours(e.keep)?.into_iter().filter(|f| wanted(&f.name)).map(|f| f.id).collect();
            let mut failed = None;
            for &id in &ids {
                if let Err(why) = delete_id(e, id) { failed.get_or_insert(why); }
            }
            match failed { Some(why) => Err(why), None => Ok(ids.len()) }
        }
    }

    /// Unregister our sublayer and provider (uninstall). Windows refuses while
    /// a filter still refers to them, so this never lifts a block.
    pub fn remove_foundation() -> Result<(), String> {
        let e = engines()?;
        let _one = one_at_a_time();
        // FWP_E_SUBLAYER_NOT_FOUND / FWP_E_PROVIDER_NOT_FOUND: already gone.
        unsafe {
            match FwpmSubLayerDeleteByKey0(e.keep, &SUBLAYER) { 0 | 0x8032_0007 => {} c => return Err(explain("couldn't remove our sublayer", c)) }
            match FwpmProviderDeleteByKey0(e.keep, &PROVIDER) { 0 | 0x8032_0005 => Ok(()), c => Err(explain("couldn't remove our provider", c)) }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::mem::{offset_of, size_of};

        #[test]
        fn ffi_layouts_match_the_sdk_probe() {
            assert_eq!(size_of::<Session>(), 72);
            assert_eq!((offset_of!(Session, display), offset_of!(Session, flags), offset_of!(Session, txn_wait_ms)), (16, 32, 36));
            assert_eq!(size_of::<Provider>(), 64);
            assert_eq!((offset_of!(Provider, flags), offset_of!(Provider, data), offset_of!(Provider, service_name)), (32, 40, 56));
            assert_eq!(size_of::<SubLayer>(), 72);
            assert_eq!((offset_of!(SubLayer, provider), offset_of!(SubLayer, data), offset_of!(SubLayer, weight)), (40, 48, 64));
            assert_eq!(size_of::<Filter>(), 200);
            assert_eq!((offset_of!(Filter, flags), offset_of!(Filter, provider), offset_of!(Filter, data)), (32, 40, 48));
            assert_eq!((offset_of!(Filter, layer), offset_of!(Filter, sublayer), offset_of!(Filter, weight)), (64, 80, 96));
            assert_eq!((offset_of!(Filter, num_conditions), offset_of!(Filter, conditions), offset_of!(Filter, action)), (112, 120, 128));
            assert_eq!((offset_of!(Filter, context), offset_of!(Filter, reserved), offset_of!(Filter, id), offset_of!(Filter, effective_weight)), (152, 168, 176, 184));
            assert_eq!((size_of::<Action>(), offset_of!(Action, filter_type)), (20, 4));
            assert_eq!((size_of::<Condition>(), offset_of!(Condition, match_type), offset_of!(Condition, value)), (40, 16, 24));
            assert_eq!((size_of::<Value>(), size_of::<ByteBlob>(), size_of::<Guid>()), (16, 16, 16));
        }

        #[test]
        fn a_session_block_never_takes_the_place_of_a_lasting_one() {
            assert_eq!(replaced(&[], Life::Session), Some(vec![]));
            assert_eq!(replaced(&[(1, false), (2, false)], Life::Session), Some(vec![1, 2]));
            assert_eq!(replaced(&[(1, false), (2, true)], Life::Session), None, "your block stays");
            // Your own block replaces whatever is there, temporary or not.
            assert_eq!(replaced(&[(1, false), (2, true)], Life::Persistent), Some(vec![1, 2]));
        }

        const HELD: &str = "ThoughtSlayer_wfptest_hold";

        /// The child half of `live_elevated_kill`: adds a session block on
        /// 127.0.0.77 and waits to be killed. Does nothing unless asked.
        #[test]
        #[ignore]
        fn live_hold_session_block() {
            if std::env::var("TS_HOLD_BLOCK").is_err() { return; }
            let ip: IpAddr = "127.0.0.77".parse().unwrap();
            add(&Spec { name: HELD, outbound: true, ip: Some(ip), program: None }, Life::Session).expect("added");
            std::thread::sleep(std::time::Duration::from_secs(60));
        }

        /// Elevated live check: a process that is killed (not asked to quit)
        /// takes its session blocks with it. Only 127.0.0.77 is blocked, an
        /// address only this test uses.
        #[test]
        #[ignore]
        fn live_elevated_kill() {
            use std::net::{TcpListener, TcpStream};
            use std::time::Duration;
            let l = TcpListener::bind("127.0.0.77:0").unwrap();
            let addr = l.local_addr().unwrap();
            let reach = || TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_ok();
            let has = || names().expect("needs Administrator").iter().any(|n| n == HELD);
            let until = |want: bool| (0..100).any(|_| { let ok = has() == want; if !ok { std::thread::sleep(Duration::from_millis(100)); } ok });
            assert!(reach(), "reachable before");
            assert!(!has(), "no leftover");
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["live_hold_session_block", "--ignored"]).env("TS_HOLD_BLOCK", "1").spawn().unwrap();
            let (added, cut) = (until(true), !reach());
            let _ = child.kill();
            let _ = child.wait();
            let (gone, back) = (until(false), reach());
            println!("added {added}, cut {cut}; after killing: gone {gone}, reachable {back}");
            let _ = delete(HELD);
            assert!(added && cut && gone && back);
        }

        /// Elevated live check of I-3: a block filter that isn't under our
        /// provider, on this test program only, added in a dynamic session (it
        /// goes when the session does, whatever happens), is read back and
        /// judged. Nothing else is blocked and nothing leaves this PC.
        #[test]
        #[ignore]
        fn live_elevated_muzzle() {
            use crate::core::muzzle;
            let exe = std::env::current_exe().unwrap().to_string_lossy().into_owned();
            let own = vec![exe.rsplit('\\').next().unwrap().to_string()];
            let mine = |v: &[muzzle::Muzzle]| v.iter().filter(|m| m.program.eq_ignore_ascii_case(&own[0])).cloned().collect::<Vec<_>>();
            let before = program_filters().expect("needs Administrator");
            println!("{} program block filters on this PC", before.len());
            for m in muzzle::judge(&before, &[]) { println!("  already there: {}", m.detail()); }
            assert!(mine(&muzzle::judge(&before, &own)).is_empty(), "nothing blocks the test program yet");
            unsafe {
                let h = open(true).expect("dynamic session");
                let mut app: *mut ByteBlob = null_mut();
                let w = wide(&exe);
                assert_eq!(FwpmGetAppIdFromFileName0(w.as_ptr(), &mut app), 0);
                let condition = Condition { field: COND_APP_ID, match_type: MATCH_EQUAL, value: Value { kind: BYTE_BLOB_TYPE, v: app as u64 } };
                let name = wide("ThoughtSlayer selftest muzzle");
                let f = Filter {
                    key: guid(0, 0, 0, [0; 8]), display: DisplayData { name: name.as_ptr(), description: null() },
                    flags: 0, provider: null(), data: ByteBlob { size: 0, data: null_mut() }, layer: CONNECT_V4,
                    sublayer: guid(0, 0, 0, [0; 8]), weight: Value { kind: 0, v: 0 }, num_conditions: 1, conditions: &condition,
                    action: Action { kind: ACTION_BLOCK, filter_type: guid(0, 0, 0, [0; 8]) }, context: [0; 2],
                    reserved: null_mut(), id: 0, effective_weight: Value { kind: 0, v: 0 },
                };
                let mut id = 0u64;
                let added = FwpmFilterAdd0(h, &f, null(), &mut id);
                let seen = program_filters().map(|v| mine(&muzzle::judge(&v, &own)));
                let mut p = app as *mut c_void;
                FwpmFreeMemory0(&mut p);
                FwpmEngineClose0(h);
                let after = program_filters().map(|v| mine(&muzzle::judge(&v, &own)));
                println!("added 0x{added:08X}; seen {seen:?}; after closing {after:?}");
                assert_eq!(added, 0, "filter added");
                let seen = seen.expect("readable");
                assert_eq!(seen.len(), 1);
                assert!(seen[0].maker == Maker::Unnamed && !seen[0].lasting && !seen[0].partly, "{:?}", seen[0]);
                assert!(seen[0].path.to_lowercase().starts_with(r"\device\"), "{}", seen[0].path);
                assert!(after.expect("readable").is_empty(), "gone with its session");
            }
        }

        /// Live, read-only: what one listing costs (each list and delete reads
        /// every filter on the PC). Needs Administrator.
        #[test]
        #[ignore]
        fn live_list_timing() {
            for _ in 0..3 {
                let t = std::time::Instant::now();
                let got = names();
                println!("list {:?} in {:?}", got.map(|v| v.len()), t.elapsed());
            }
        }

        #[test]
        fn a_block_with_neither_address_nor_program_is_refused() {
            let spec = Spec { name: "x", outbound: true, ip: None, program: None };
            assert!(add(&spec, Life::Session).is_err());
        }

        /// Elevated live check (run as Administrator). Nothing leaves this PC
        /// and nothing else is touched: every block is scoped to this test
        /// program, or to 127.0.0.77, an address only it uses. Nothing panics
        /// before every filter is removed again.
        #[test]
        #[ignore]
        fn live_elevated_wfp() {
            use std::net::{TcpListener, TcpStream};
            use std::time::Duration;
            let mut fails: Vec<String> = Vec::new();
            macro_rules! check { ($what:expr, $ok:expr, $detail:expr) => {{
                let ok: bool = $ok;
                println!("{} {} \u{2014} {}", if ok { "PASS" } else { "FAIL" }, $what, $detail);
                if !ok { fails.push($what.to_string()); }
            }}; }
            let exe = std::env::current_exe().unwrap().to_string_lossy().into_owned();
            println!("program {exe}");
            let lone: IpAddr = "127.0.0.77".parse().unwrap();
            let l77 = TcpListener::bind((lone, 0)).unwrap();
            let l4 = TcpListener::bind("127.0.0.1:0").unwrap();
            let l6 = TcpListener::bind("[::1]:0").unwrap();
            // Connected *and* accepted: an inbound block shows only at accept.
            let reach = |l: &TcpListener| {
                l.set_nonblocking(true).unwrap();
                while l.accept().is_ok() {}
                let c = TcpStream::connect_timeout(&l.local_addr().unwrap(), Duration::from_secs(2));
                let ok = c.is_ok() && (0..20).any(|_| { let a = l.accept().is_ok(); if !a { std::thread::sleep(Duration::from_millis(50)); } a });
                ok
            };
            check!("reachable before", reach(&l77) && reach(&l4) && reach(&l6), "");

            let has = |n: &str| names().map_or(false, |v| v.iter().any(|x| x == n));
            let me4: IpAddr = "127.0.0.1".parse().unwrap();
            let me6: IpAddr = "::1".parse().unwrap();
            let cases: [(&str, &TcpListener, bool, Option<IpAddr>, Option<&str>); 6] = [
                ("ThoughtSlayer_wfptest_ip_out", &l77, true, Some(lone), None),
                ("ThoughtSlayer_wfptest_app_out", &l4, true, None, Some(&exe)),
                ("ThoughtSlayer_wfptest_app_in", &l4, false, None, Some(&exe)),
                ("ThoughtSlayer_wfptest_both_out", &l4, true, Some(me4), Some(&exe)),
                ("ThoughtSlayer_wfptest_both_in", &l4, false, Some(me4), Some(&exe)),
                ("ThoughtSlayer_wfptest_v6_out", &l6, true, Some(me6), Some(&exe)),
            ];
            for (name, listener, outbound, ip, program) in cases {
                for life in [Life::Persistent, Life::Session] {
                    let spec = Spec { name, outbound, ip, program };
                    let added = add(&spec, life);
                    let cut = !reach(listener);
                    check!(format!("{name} {life:?} blocks"), added.is_ok() && has(name) && cut, format!("add {added:?}, cut {cut}"));
                    let removed = delete(name);
                    let back = reach(listener);
                    check!(format!("{name} {life:?} lifts"), removed.is_ok() && !has(name) && back, format!("delete {removed:?}, reachable {back}"));
                }
            }

            // The app's own path: a program block goes in, is listed beside
            // netsh's rules, and lifts.
            let fw = crate::core::firewall::FirewallManager::new();
            let base = crate::core::firewall::program_block_rule_base(&exe);
            let (ok, msg) = fw.block_program(&exe);
            let listed = fw.list_rules().iter().filter(|r| r.starts_with(&base)).count();
            let cut = !reach(&l4);
            check!("program block through the app's path", ok && listed == 2 && cut && !msg.contains("until lifted"), format!("{msg}; listed {listed}, cut {cut}"));
            let (ok, msg) = fw.unblock_program(&exe);
            let listed = fw.list_rules().iter().filter(|r| r.starts_with(&base)).count();
            let back = reach(&l4);
            check!("program unblock (undo)", ok && listed == 0 && back, format!("{msg}; listed {listed}, reachable {back}"));

            // A session block disappears with its session (what happens when
            // the app exits or dies); a persistent one stays.
            let spec = |name| Spec { name, outbound: true, ip: Some(lone), program: None };
            let a = add(&spec("ThoughtSlayer_wfptest_session"), Life::Session);
            let b = add(&spec("ThoughtSlayer_wfptest_kept"), Life::Persistent);
            if let Some(e) = ENGINES.lock().unwrap().take() { unsafe { FwpmEngineClose0(e.session); FwpmEngineClose0(e.keep); } }
            let (gone, kept) = (!has("ThoughtSlayer_wfptest_session"), has("ThoughtSlayer_wfptest_kept"));
            check!("session block ends with the session", a.is_ok() && gone, format!("add {a:?}, gone {gone}"));
            check!("persistent block outlives it", b.is_ok() && kept, format!("add {b:?}, kept {kept}"));
            let _ = delete("ThoughtSlayer_wfptest_kept");
            check!("reachable after everything", reach(&l77) && reach(&l4) && reach(&l6), "");

            // Leave the machine as found: no test filter, and no provider or
            // sublayer if nothing of ours was there before this run.
            let left = names().unwrap_or_default();
            check!("no test filter left", !left.iter().any(|n| n.starts_with("ThoughtSlayer_wfptest_")), format!("{left:?}"));
            if left.is_empty() {
                if let Ok(e) = engines() {
                    unsafe { println!("removed sublayer {} provider {}", FwpmSubLayerDeleteByKey0(e.keep, &SUBLAYER), FwpmProviderDeleteByKey0(e.keep, &PROVIDER)); }
                }
            }
            println!("{} failed", fails.len());
            assert!(fails.is_empty(), "failed: {fails:?}");
        }
    }
}
