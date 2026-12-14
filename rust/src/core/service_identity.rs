//! What a Windows service *is*, and which one owns a socket
//! (SERVICE_ID_MAP_PLAN A-2..A-4, ATT&CK T1543.003).
//!
//! `services.rs` says which services run in a process. Two gaps remain:
//!
//! - **Which service owns this socket.** One svchost can host several
//!   services. Windows tags each socket with the service that opened it, and
//!   `GetOwnerModuleFrom{Tcp,Udp}{,6}Entry` returns that tag: the same thing
//!   `netstat -b` prints. A-0 probe, 2026-10-30, unelevated: every svchost
//!   socket was named (IKEEXT on 500/4500, SSDPSRV on 1900, Dnscache on
//!   5353/5355…), 149 sockets in ~5 ms. Only protected processes refused
//!   (error 5), and closing sockets with PID 0 had no owner (1168).
//! - **Who wrote its code.** svchost.exe is always Microsoft's, so its
//!   signature says nothing about the service. The code is the service's
//!   `ServiceDll`; that file's signature is the publisher that matters. A
//!   DLL that is unsigned, or lives where any program can write, inside
//!   svchost is a known way to hide code (T1543.003).
//!
//! Plus the plain facts a person needs: what the service does (its own
//! description), the account it runs as, when it starts.
//!
//! Everything here is local OS calls on the services worker thread, made
//! only when a new socket or process appears. Nothing leaves the machine.

/// A socket, as the tables key it: (PID, UDP?, local port).
pub type SockKey = (u32, bool, u16);

/// One service's identity, read once from its configuration.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ServiceIdentity {
    /// Key name ("Dnscache").
    pub name:        String,
    /// Its own description, as Windows shows it in Services.
    pub description: String,
    /// The account it runs as ("NT AUTHORITY\LocalService", "LocalSystem").
    pub account:     String,
    /// 2 = with Windows, 3 = when needed, 4 = disabled (SERVICE_*_START).
    pub start:       u32,
    /// Its command line (ImagePath).
    pub binary:      String,
    /// svchost's `-k` group ("" for a service with its own program).
    pub group:       String,
    /// `ServiceDll`, expanded ("" = the code is its own program).
    pub dll:         String,
    /// The file that holds its code: the DLL, else the program.
    pub code:        String,
    pub signed:      bool,
    pub signer:      String,
    /// Why the configuration couldn't be read (None = read).
    pub error:       Option<String>,
}

impl ServiceIdentity {
    /// "dnsrslvr.dll" — the code file's name.
    pub fn code_file(&self) -> &str {
        self.code.rsplit(['\\', '/']).next().unwrap_or(&self.code)
    }

    /// Who wrote the code, for a person: the signer, or that nobody signed it.
    pub fn publisher_words(&self) -> String {
        match (self.signed, self.signer.is_empty(), self.code.is_empty()) {
            (_, _, true) => "unknown (no code file)".into(),
            (true, false, _) => self.signer.clone(),
            (true, true, _) => "signed".into(),
            (false, _, _) => "not signed".into(),
        }
    }
}

/// `%SystemRoot%\System32\x.dll` → `C:\WINDOWS\System32\x.dll`. Unknown
/// variables are left as they are.
pub fn expand_env(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(a) = rest.find('%') {
        out.push_str(&rest[..a]);
        let after = &rest[a + 1..];
        match after.find('%') {
            Some(b) if b > 0 => {
                let var = &after[..b];
                match std::env::var(var) {
                    Ok(v) => out.push_str(&v),
                    Err(_) => { out.push('%'); out.push_str(var); out.push('%'); }
                }
                rest = &after[b + 1..];
            }
            _ => { out.push('%'); rest = after; }
        }
    }
    out.push_str(rest);
    out
}

/// The program a service command line starts: the quoted path, else
/// everything up to ".exe".
pub fn program_of(binary: &str) -> String {
    let b = binary.trim();
    if let Some(q) = b.strip_prefix('"') {
        return q.split('"').next().unwrap_or("").to_string();
    }
    let low = b.to_ascii_lowercase();
    match low.find(".exe") {
        Some(i) => b[..i + 4].to_string(),
        None => b.split_whitespace().next().unwrap_or("").to_string(),
    }
}

/// svchost's group: the word after `-k` ("netsvcs").
pub fn svchost_group(binary: &str) -> String {
    let mut it = binary.split_whitespace();
    while let Some(w) = it.next() {
        if w.eq_ignore_ascii_case("-k") || w.eq_ignore_ascii_case("/k") {
            return it.next().unwrap_or("").to_string();
        }
    }
    String::new()
}

/// The account in plain words.
pub fn account_words(account: &str) -> String {
    let a = account.trim();
    let low = a.to_ascii_lowercase();
    if low.is_empty() || low == "localsystem" || low.ends_with("\\system") {
        "Local System (full control of this PC)".into()
    } else if low.ends_with("localservice") || low.ends_with("local service") {
        "Local Service (limited rights)".into()
    } else if low.ends_with("networkservice") || low.ends_with("network service") {
        "Network Service (limited rights)".into()
    } else {
        a.to_string()
    }
}

/// When it starts, in plain words.
pub fn start_words(start: u32) -> &'static str {
    match start {
        0 | 1 => "starts with Windows (driver)",
        2 => "starts with Windows",
        3 => "starts when something needs it",
        4 => "disabled",
        _ => "",
    }
}

/// Ports a service is known to use, with what they're for. Only ever used
/// to *confirm* a door ("UDP 1900 is SSDP Discovery's own port"): services
/// also open random high ports, so a port missing here proves nothing.
const USUAL_PORTS: &[(&str, bool, u16, &str)] = &[
    ("IKEEXT", true, 500, "IPsec key exchange (VPN and secure connections)"),
    ("IKEEXT", true, 4500, "IPsec through home routers (NAT traversal)"),
    ("SSDPSRV", true, 1900, "finding devices on your network (SSDP / UPnP)"),
    ("Dnscache", true, 5353, "finding devices by name on your network (multicast DNS)"),
    ("Dnscache", true, 5355, "name lookups between nearby PCs (LLMNR)"),
    ("QWAVE", true, 2177, "audio / video streaming quality on home networks"),
    ("QWAVE", false, 2177, "audio / video streaming quality on home networks"),
    ("RpcSs", false, 135, "Windows' remote procedure calls (RPC endpoint mapper)"),
    ("FDResPub", true, 3702, "announcing this PC to others on the network (WS-Discovery)"),
    ("fdPHost", true, 3702, "finding other devices on the network (WS-Discovery)"),
    ("DoSvc", false, 7680, "sharing Windows updates with nearby PCs (Delivery Optimization)"),
    ("TermService", false, 3389, "Remote Desktop"),
    ("TermService", true, 3389, "Remote Desktop"),
    ("WinRM", false, 5985, "Windows remote management (HTTP)"),
    ("WinRM", false, 5986, "Windows remote management (HTTPS)"),
    ("W32Time", true, 123, "keeping the clock right (NTP)"),
    ("Dhcp", true, 68, "getting an address from your router (DHCP)"),
    ("Dhcp", true, 546, "getting an IPv6 address (DHCPv6)"),
    ("upnphost", false, 2869, "hosting UPnP devices"),
    ("CDPSvc", false, 5040, "Connected Devices Platform (phone / PC handoff)"),
    ("SharedAccess", true, 53, "sharing this PC's internet connection (DNS)"),
    ("SharedAccess", true, 67, "sharing this PC's internet connection (DHCP)"),
];

/// What this port is for, when it is one the service is known to use.
pub fn usual_port(service: &str, udp: bool, port: u16) -> Option<&'static str> {
    USUAL_PORTS.iter()
        .find(|(s, u, p, _)| s.eq_ignore_ascii_case(service) && *u == udp && *p == port)
        .map(|(_, _, _, why)| *why)
}

/// The evidence fact a service adds to a connection it owns: weight and text.
/// Negative only for code hidden in svchost (T1543.003): an unsigned
/// ServiceDll, or one loaded from a folder any program can write to. A
/// service with its own program is judged by that program's own signature
/// already, so it only gets the plain statement.
pub fn judge(id: &ServiceIdentity, display: &str, sys_drive: &str) -> Option<(i16, String)> {
    if id.error.is_some() || id.code.is_empty() { return None; }
    let who = if display.is_empty() { id.name.as_str() } else { display };
    let file = id.code_file();
    let class = crate::core::identity::classify_path(&id.code, sys_drive);
    let in_svchost = !id.dll.is_empty();
    if in_svchost && !id.signed && class.replaceable() {
        return Some((-50, format!("svchost runs the service {} from an unsigned file in a folder any program can write to ({}): a known way to hide code (T1543.003)", who, id.code)));
    }
    if in_svchost && !id.signed {
        return Some((-35, format!("svchost runs the service {} from an unsigned file ({}): a known way to hide code (T1543.003)", who, id.code)));
    }
    if in_svchost && class.replaceable() {
        return Some((-30, format!("svchost loads the service {} from a folder any program can write to ({})", who, id.code)));
    }
    let microsoft = id.signer.to_ascii_lowercase().starts_with("microsoft");
    Some((0, if microsoft {
        format!("this is the Windows service {} ({}, signed by {})", who, file, id.signer)
    } else if id.signed && !id.signer.is_empty() {
        format!("this is {}'s service {} ({})", id.signer, who, file)
    } else {
        format!("this is the service {} ({})", who, file)
    }))
}

/// Fill the derived fields of an identity from its raw configuration.
fn finish(mut id: ServiceIdentity, dll_raw: &str) -> ServiceIdentity {
    id.group = svchost_group(&id.binary);
    id.dll = if dll_raw.is_empty() { String::new() } else { expand_env(dll_raw) };
    id.code = if !id.dll.is_empty() { id.dll.clone() } else { expand_env(&program_of(&id.binary)) };
    if !id.code.is_empty() {
        let (signed, signer) = crate::core::process_resolver::ProcessResolver::check_signature(&id.code);
        id.signed = signed;
        id.signer = signer;
    }
    id
}

/// Read the identities of these services (worker thread: one SCM handle,
/// one signature check per code file).
pub fn identify(names: &[String]) -> Vec<ServiceIdentity> {
    ffi::configs(names).into_iter()
        .map(|(id, dll)| if id.error.is_some() { id } else { finish(id, &dll) })
        .collect()
}

/// Ask Windows which service owns each socket of `pids`. Returns the
/// sockets it named, and every socket of `pids` it saw (named or not), so
/// a socket that can't be named isn't asked about again.
pub fn owner_tags(pids: &std::collections::HashSet<u32>) -> (Vec<(SockKey, String)>, Vec<SockKey>) {
    if pids.is_empty() { return (Vec::new(), Vec::new()); }
    ffi::owner_tags(pids)
}

#[cfg(not(windows))]
mod ffi {
    use super::*;
    pub(super) fn configs(names: &[String]) -> Vec<(ServiceIdentity, String)> {
        names.iter().map(|n| (ServiceIdentity { name: n.clone(), error: Some("not Windows".into()), ..Default::default() }, String::new())).collect()
    }
    pub(super) fn owner_tags(_: &std::collections::HashSet<u32>) -> (Vec<(SockKey, String)>, Vec<SockKey>) { (Vec::new(), Vec::new()) }
}

#[cfg(windows)]
mod ffi {
    use super::*;
    use std::collections::HashSet;
    use std::os::raw::c_void;

    type Handle = isize;
    const SC_MANAGER_CONNECT: u32 = 0x0001;
    const SERVICE_QUERY_CONFIG: u32 = 0x0001;
    const SERVICE_CONFIG_DESCRIPTION: u32 = 1;
    const HKEY_LOCAL_MACHINE: isize = 0x8000_0002_u32 as i32 as isize;
    const RRF_RT_REG_SZ: u32 = 0x0002;
    const RRF_RT_REG_EXPAND_SZ: u32 = 0x0004;
    const RRF_NOEXPAND: u32 = 0x1000_0000;
    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const TCP_TABLE_OWNER_MODULE_ALL: u32 = 8;
    const UDP_TABLE_OWNER_MODULE: u32 = 2;
    const TCPIP_OWNER_MODULE_INFO_BASIC: i32 = 0;

    /// `QUERY_SERVICE_CONFIGW` — 64 bytes (A-0 probe, SDK 10.0.26100).
    #[repr(C)]
    pub(super) struct QueryServiceConfigW {
        pub service_type:  u32,
        pub start_type:    u32,
        pub error_control: u32,
        pub binary:        *const u16,
        pub load_group:    *const u16,
        pub tag_id:        u32,
        pub dependencies:  *const u16,
        pub start_name:    *const u16,
        pub display_name:  *const u16,
    }

    /// `MIB_TCPROW_OWNER_MODULE` — 160 bytes, PID at 20, module info at 32 (probe).
    #[repr(C)]
    pub(super) struct TcpRow {
        pub state: u32, pub local_addr: u32, pub local_port: u32,
        pub remote_addr: u32, pub remote_port: u32, pub pid: u32,
        pub created: i64, pub module: [u64; 16],
    }
    /// `MIB_TCP6ROW_OWNER_MODULE` — 192 bytes, PID at 52, module at 64 (probe).
    #[repr(C)]
    pub(super) struct Tcp6Row {
        pub local_addr: [u8; 16], pub local_scope: u32, pub local_port: u32,
        pub remote_addr: [u8; 16], pub remote_scope: u32, pub remote_port: u32,
        pub state: u32, pub pid: u32, pub created: i64, pub module: [u64; 16],
    }
    /// `MIB_UDPROW_OWNER_MODULE` — 160 bytes, PID at 8, module at 32 (probe).
    #[repr(C)]
    pub(super) struct UdpRow {
        pub local_addr: u32, pub local_port: u32, pub pid: u32,
        pub created: i64, pub flags: i32, pub module: [u64; 16],
    }
    /// `MIB_UDP6ROW_OWNER_MODULE` — 176 bytes, port at 20, PID at 24, module at 48 (probe).
    #[repr(C)]
    pub(super) struct Udp6Row {
        pub local_addr: [u8; 16], pub local_scope: u32, pub local_port: u32, pub pid: u32,
        pub created: i64, pub flags: i32, pub module: [u64; 16],
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenSCManagerW(machine: *const u16, database: *const u16, access: u32) -> Handle;
        fn OpenServiceW(scm: Handle, name: *const u16, access: u32) -> Handle;
        fn QueryServiceConfigW(svc: Handle, cfg: *mut u8, size: u32, needed: *mut u32) -> i32;
        fn QueryServiceConfig2W(svc: Handle, level: u32, buf: *mut u8, size: u32, needed: *mut u32) -> i32;
        fn CloseServiceHandle(h: Handle) -> i32;
        fn RegGetValueW(hkey: isize, sub: *const u16, value: *const u16, flags: u32, ty: *mut u32, data: *mut u8, cb: *mut u32) -> i32;
    }
    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(t: *mut u8, size: *mut u32, order: i32, af: u32, class: u32, reserved: u32) -> u32;
        fn GetExtendedUdpTable(t: *mut u8, size: *mut u32, order: i32, af: u32, class: u32, reserved: u32) -> u32;
        fn GetOwnerModuleFromTcpEntry(row: *const TcpRow, class: i32, buf: *mut c_void, size: *mut u32) -> u32;
        fn GetOwnerModuleFromTcp6Entry(row: *const Tcp6Row, class: i32, buf: *mut c_void, size: *mut u32) -> u32;
        fn GetOwnerModuleFromUdpEntry(row: *const UdpRow, class: i32, buf: *mut c_void, size: *mut u32) -> u32;
        fn GetOwnerModuleFromUdp6Entry(row: *const Udp6Row, class: i32, buf: *mut c_void, size: *mut u32) -> u32;
    }
    #[link(name = "kernel32")]
    extern "system" { fn GetLastError() -> u32; }

    fn wide(s: &str) -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() }

    /// A NUL-terminated UTF-16 string that must lie inside `buf` (the API
    /// points into the buffer it filled; anything else is refused).
    unsafe fn wstr_in(p: *const u16, buf: &[u64]) -> String {
        if p.is_null() { return String::new(); }
        let start = buf.as_ptr() as usize;
        let end = start + buf.len() * 8;
        let a = p as usize;
        if a < start || a >= end || a % 2 != 0 { return String::new(); }
        let max = (end - a) / 2;
        let mut n = 0;
        while n < max && *p.add(n) != 0 { n += 1; }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    }

    fn service_dll(name: &str) -> String {
        for sub in [format!(r"SYSTEM\CurrentControlSet\Services\{}\Parameters", name),
                    format!(r"SYSTEM\CurrentControlSet\Services\{}", name)] {
            let mut buf = vec![0u16; 1024];
            let mut size = (buf.len() * 2) as u32;
            let mut ty = 0u32;
            let r = unsafe { RegGetValueW(HKEY_LOCAL_MACHINE, wide(&sub).as_ptr(), wide("ServiceDll").as_ptr(),
                RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, &mut ty, buf.as_mut_ptr() as *mut u8, &mut size) };
            if r == 0 {
                let n = (size as usize / 2).min(buf.len());
                let s = String::from_utf16_lossy(&buf[..n]);
                return s.trim_end_matches('\0').to_string();
            }
        }
        String::new()
    }

    /// Each service's raw configuration + its raw ServiceDll value.
    pub(super) fn configs(names: &[String]) -> Vec<(ServiceIdentity, String)> {
        unsafe {
            let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
            let mut out = Vec::with_capacity(names.len());
            for name in names {
                let mut id = ServiceIdentity { name: name.clone(), ..Default::default() };
                if scm == 0 { id.error = Some(format!("OpenSCManager failed ({})", GetLastError())); out.push((id, String::new())); continue; }
                let svc = OpenServiceW(scm, wide(name).as_ptr(), SERVICE_QUERY_CONFIG);
                if svc == 0 { id.error = Some(format!("OpenService failed ({})", GetLastError())); out.push((id, String::new())); continue; }
                let mut buf: Vec<u64> = vec![0; 8192 / 8];
                let mut need = 0u32;
                if QueryServiceConfigW(svc, buf.as_mut_ptr() as *mut u8, (buf.len() * 8) as u32, &mut need) != 0 {
                    let c = &*(buf.as_ptr() as *const QueryServiceConfigW);
                    id.start = c.start_type;
                    id.binary = wstr_in(c.binary, &buf);
                    id.account = wstr_in(c.start_name, &buf);
                } else {
                    id.error = Some(format!("QueryServiceConfig failed ({})", GetLastError()));
                }
                let mut dbuf: Vec<u64> = vec![0; 8192 / 8];
                if QueryServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, dbuf.as_mut_ptr() as *mut u8, (dbuf.len() * 8) as u32, &mut need) != 0 {
                    // SERVICE_DESCRIPTIONW: one string pointer.
                    let p = *(dbuf.as_ptr() as *const *const u16);
                    id.description = wstr_in(p, &dbuf).trim().to_string();
                }
                CloseServiceHandle(svc);
                let dll = service_dll(name);
                out.push((id, dll));
            }
            if scm != 0 { CloseServiceHandle(scm); }
            out
        }
    }

    /// Size-probe then fetch one owner-module table (u64-backed: the rows
    /// hold 8-byte fields). None on error.
    fn table(udp: bool, af: u32, class: u32) -> Option<Vec<u64>> {
        const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
        let call = |p: *mut u8, sz: &mut u32| unsafe {
            if udp { GetExtendedUdpTable(p, sz, 0, af, class, 0) } else { GetExtendedTcpTable(p, sz, 0, af, class, 0) }
        };
        let mut size = 0u32;
        let r = call(std::ptr::null_mut(), &mut size);
        if r != 0 && r != ERROR_INSUFFICIENT_BUFFER { return None; }
        for _ in 0..5 {
            let want = size as usize + size as usize / 4 + 4096;
            let mut buf = vec![0u64; want.div_ceil(8)];
            let mut sz = (buf.len() * 8) as u32;
            match call(buf.as_mut_ptr() as *mut u8, &mut sz) {
                0 => return Some(buf),
                ERROR_INSUFFICIENT_BUFFER => size = sz,
                _ => return None,
            }
        }
        None
    }

    /// The rows of a fetched table: a u32 count, then rows from offset 8.
    unsafe fn rows<T>(buf: &[u64]) -> &[T] {
        let n = *(buf.as_ptr() as *const u32) as usize;
        let cap = (buf.len() * 8).saturating_sub(8) / std::mem::size_of::<T>();
        std::slice::from_raw_parts((buf.as_ptr() as *const u8).add(8) as *const T, n.min(cap))
    }

    /// The owner tag of one row: `TCPIP_OWNER_MODULE_BASIC_INFO.pModuleName`.
    fn tag(call: impl FnOnce(*mut c_void, *mut u32) -> u32) -> Option<String> {
        let mut buf: Vec<u64> = vec![0; 4096 / 8];
        let mut size = (buf.len() * 8) as u32;
        if call(buf.as_mut_ptr() as *mut c_void, &mut size) != 0 { return None; }
        let name = unsafe { wstr_in(*(buf.as_ptr() as *const *const u16), &buf) };
        (!name.is_empty()).then_some(name)
    }

    fn port(p: u32) -> u16 { u16::from_be((p & 0xFFFF) as u16) }

    pub(super) fn owner_tags(pids: &HashSet<u32>) -> (Vec<(SockKey, String)>, Vec<SockKey>) {
        let mut named = Vec::new();
        let mut seen = Vec::new();
        let mut note = |key: SockKey, t: Option<String>| {
            seen.push(key);
            if let Some(t) = t { named.push((key, t)); }
        };
        unsafe {
            if let Some(b) = table(false, AF_INET, TCP_TABLE_OWNER_MODULE_ALL) {
                for r in rows::<TcpRow>(&b).iter().filter(|r| pids.contains(&r.pid)) {
                    note((r.pid, false, port(r.local_port)), tag(|p, s| GetOwnerModuleFromTcpEntry(r, TCPIP_OWNER_MODULE_INFO_BASIC, p, s)));
                }
            }
            if let Some(b) = table(false, AF_INET6, TCP_TABLE_OWNER_MODULE_ALL) {
                for r in rows::<Tcp6Row>(&b).iter().filter(|r| pids.contains(&r.pid)) {
                    note((r.pid, false, port(r.local_port)), tag(|p, s| GetOwnerModuleFromTcp6Entry(r, TCPIP_OWNER_MODULE_INFO_BASIC, p, s)));
                }
            }
            if let Some(b) = table(true, AF_INET, UDP_TABLE_OWNER_MODULE) {
                for r in rows::<UdpRow>(&b).iter().filter(|r| pids.contains(&r.pid)) {
                    note((r.pid, true, port(r.local_port)), tag(|p, s| GetOwnerModuleFromUdpEntry(r, TCPIP_OWNER_MODULE_INFO_BASIC, p, s)));
                }
            }
            if let Some(b) = table(true, AF_INET6, UDP_TABLE_OWNER_MODULE) {
                for r in rows::<Udp6Row>(&b).iter().filter(|r| pids.contains(&r.pid)) {
                    note((r.pid, true, port(r.local_port)), tag(|p, s| GetOwnerModuleFromUdp6Entry(r, TCPIP_OWNER_MODULE_INFO_BASIC, p, s)));
                }
            }
        }
        (named, seen)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_layout_matches_sdk() {
        // Sizes from the A-0 C probe against the SDK 10.0.26100 headers.
        #[cfg(windows)]
        {
            use std::mem::{offset_of, size_of};
            assert_eq!(size_of::<ffi::QueryServiceConfigW>(), 64);
            assert_eq!(offset_of!(ffi::QueryServiceConfigW, binary), 16);
            assert_eq!(offset_of!(ffi::QueryServiceConfigW, start_name), 48);
            assert_eq!((size_of::<ffi::TcpRow>(), offset_of!(ffi::TcpRow, created), offset_of!(ffi::TcpRow, module)), (160, 24, 32));
            assert_eq!((size_of::<ffi::Tcp6Row>(), offset_of!(ffi::Tcp6Row, pid), offset_of!(ffi::Tcp6Row, created), offset_of!(ffi::Tcp6Row, module)), (192, 52, 56, 64));
            assert_eq!((size_of::<ffi::UdpRow>(), offset_of!(ffi::UdpRow, pid), offset_of!(ffi::UdpRow, created), offset_of!(ffi::UdpRow, module)), (160, 8, 16, 32));
            assert_eq!((size_of::<ffi::Udp6Row>(), offset_of!(ffi::Udp6Row, local_port), offset_of!(ffi::Udp6Row, pid), offset_of!(ffi::Udp6Row, created), offset_of!(ffi::Udp6Row, module)), (176, 20, 24, 32, 48));
        }
    }

    #[test]
    fn command_lines_and_words() {
        assert_eq!(program_of(r#""C:\Program Files\LGHUB\lghub_updater.exe" --run-as-service"#), r"C:\Program Files\LGHUB\lghub_updater.exe");
        assert_eq!(program_of(r"C:\WINDOWS\system32\svchost.exe -k netsvcs -p"), r"C:\WINDOWS\system32\svchost.exe");
        assert_eq!(svchost_group(r"C:\WINDOWS\system32\svchost.exe -k LocalServiceAndNoImpersonation -p"), "LocalServiceAndNoImpersonation");
        assert_eq!(svchost_group(r"C:\x\own.exe --flag"), "");
        assert!(account_words(r"NT AUTHORITY\LocalService").starts_with("Local Service"));
        assert!(account_words("LocalSystem").starts_with("Local System"));
        assert!(account_words(r"NT AUTHORITY\NetworkService").starts_with("Network Service"));
        assert_eq!(account_words(r".\backup"), r".\backup");
        assert_eq!(start_words(4), "disabled");
        std::env::set_var("TS_TEST_ROOT", r"C:\W");
        assert_eq!(expand_env(r"%TS_TEST_ROOT%\System32\x.dll"), r"C:\W\System32\x.dll");
        assert_eq!(expand_env(r"%TS_NOT_SET_9f%\a"), r"%TS_NOT_SET_9f%\a", "unknown variables stay");
        assert_eq!(expand_env("100%"), "100%");
    }

    #[test]
    fn the_port_catalog_only_confirms() {
        assert!(usual_port("SSDPSRV", true, 1900).is_some());
        assert!(usual_port("ssdpsrv", true, 1900).is_some(), "service names are case-insensitive");
        assert!(usual_port("SSDPSRV", false, 1900).is_none(), "TCP 1900 isn't SSDP's");
        assert!(usual_port("Dnscache", true, 54235).is_none(), "random high ports aren't listed (and aren't flagged)");
    }

    fn id(dll: &str, code: &str, signed: bool, signer: &str) -> ServiceIdentity {
        ServiceIdentity { name: "Svc".into(), dll: dll.into(), code: code.into(), signed, signer: signer.into(), ..Default::default() }
    }

    #[test]
    fn hidden_svchost_code_counts_against_it() {
        let d = "c:";
        let w = judge(&id(r"C:\Windows\System32\dnsrslvr.dll", r"C:\Windows\System32\dnsrslvr.dll", true, "Microsoft Windows"), "DNS Client", d).unwrap();
        assert_eq!(w.0, 0);
        assert!(w.1.contains("Windows service DNS Client") && w.1.contains("dnsrslvr.dll"), "{}", w.1);
        let v = judge(&id(r"C:\Program Files\Intel\x.dll", r"C:\Program Files\Intel\x.dll", true, "Intel Corporation"), "Intel Thing", d).unwrap();
        assert_eq!(v.0, 0);
        assert!(v.1.starts_with("this is Intel Corporation's service"), "{}", v.1);
        let u = judge(&id(r"C:\Windows\System32\evil.dll", r"C:\Windows\System32\evil.dll", false, ""), "", d).unwrap();
        assert_eq!(u.0, -35);
        assert!(u.1.contains("T1543.003"));
        let uw = judge(&id(r"C:\Users\x\AppData\Roaming\e.dll", r"C:\Users\x\AppData\Roaming\e.dll", false, ""), "", d).unwrap();
        assert_eq!(uw.0, -50);
        let sw = judge(&id(r"C:\ProgramData\v\s.dll", r"C:\ProgramData\v\s.dll", true, "Vendor"), "", d).unwrap();
        assert_eq!(sw.0, -30);
        // Its own program (no ServiceDll): that program's signature already
        // speaks for it — only the plain statement.
        let own = judge(&id("", r"C:\Users\x\AppData\Local\a.exe", false, ""), "A", d).unwrap();
        assert_eq!(own.0, 0);
        // Unread configuration: nothing claimed.
        let mut e = id("", "", false, "");
        e.error = Some("denied".into());
        assert!(judge(&e, "", d).is_none());
    }

    #[test]
    fn live_owner_tags_and_identity() {
        // Unelevated is enough (A-0 probe). Every service process with a
        // socket: its sockets are seen, and svchost ones are named.
        let raw = crate::core::services::enumerate().expect("SCM");
        let pids: std::collections::HashSet<u32> = raw.iter().map(|r| r.0).filter(|&p| p > 4).collect();
        let (named, seen) = owner_tags(&pids);
        #[cfg(windows)]
        {
            assert!(!seen.is_empty(), "a running Windows has service sockets (RPC on 135 at least)");
            assert!(!named.is_empty(), "the owner tag names services unelevated");
            let ids = identify(&["Dnscache".to_string()]);
            assert_eq!(ids.len(), 1);
            let d = &ids[0];
            assert!(d.error.is_none(), "{:?}", d.error);
            assert!(d.dll.to_ascii_lowercase().ends_with("dnsrslvr.dll"), "{}", d.dll);
            assert!(!d.description.is_empty() && !d.account.is_empty());
            assert!(d.signed, "Windows' own DNS Client is signed");
        }
        let _ = (named, seen);
    }

    /// Due-diligence sweep: every running service's code, judged. Prints
    /// each one not signed by Microsoft and every negative judgment (run it
    /// unelevated and elevated; compare). `cargo test --lib
    /// live_service_sweep_prints -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn live_service_sweep_prints() {
        let raw = crate::core::services::enumerate().expect("SCM");
        let mut names: Vec<String> = crate::core::services::build_map(raw).values().flatten().map(|s| s.name.clone()).collect();
        names.sort();
        names.dedup();
        let drive = crate::core::identity::system_drive();
        let ids = identify(&names);
        let (mut ms, mut other, mut bad, mut unread) = (0, 0, 0, 0);
        for id in &ids {
            if id.error.is_some() { unread += 1; println!("UNREAD   {:<32} {:?}", id.name, id.error); continue; }
            let j = judge(id, "", &drive);
            let microsoft = id.signer.to_ascii_lowercase().starts_with("microsoft");
            if microsoft { ms += 1 } else { other += 1 }
            if let Some((w, t)) = j.as_ref().filter(|(w, _)| *w < 0) { bad += 1; println!("NEGATIVE {:<32} {} {}", id.name, w, t); }
            if !microsoft {
                println!("VENDOR   {:<32} signed={} signer={:?} code={} as={}", id.name, id.signed, id.signer, id.code, id.account);
            }
        }
        println!("services {} | Microsoft {} | other {} | negative {} | unread {}", ids.len(), ms, other, bad, unread);
    }
}
