//! GHOST-THREAD — a connection made by code that isn't part of any program
//! file (INTELLIGENCE_BATCH2_PLAN D3; research recorded in
//! INTELLIGENCE_BATCH3_PLAN §9, 2026-10-29).
//!
//! Every normal thread starts in a loaded image (the .exe or a DLL). Injected
//! code (Cobalt Strike / Sliver-class beacons, reflective loaders) starts in
//! private or mapped executable memory. Kernel-Network logs connects in the
//! kernel's context, so it can't say which thread connected; Winsock-AFD logs
//! them in the caller's (measured): events 1018 `AfdConnectWithAddress` and
//! 1021 `AfdConnectExWithAddress`, layout read from the live manifest:
//!   EnterExit u32 @0, Location u32 @4, Process ptr @8, Endpoint ptr,
//!   Buffer ptr, BufferLength u32, Status u32, AddressLen u32, Address
//!   (a sockaddr) → Address at 8 + 3·ptr + 12 (44 on x64).
//!
//! Measured baseline on this PC: 0 of 2954 threads in the user's programs
//! (browsers, chat, .NET) start outside an image; every system-process hit
//! was Windhawk's 4 KB injection stub (its module loaded in all 94). So a
//! known injector's stub is named and kept as evidence, never an alarm.

/// What the connecting thread's start address sits in (only non-image,
/// executable starts).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Region {
    /// MEM_PRIVATE (0x20000) or MEM_MAPPED (0x40000).
    pub kind:    u32,
    /// The thread's start address.
    pub start:   u64,
    /// The start is the first byte of its allocation.
    pub at_base: bool,
    /// Size of the region holding the start address, and its protection.
    pub size:    u64,
    pub protect: u32,
    /// The first 32 bytes at the start address (a stub's fingerprint).
    pub head:    [u8; 32],
}

pub const MEM_IMAGE: u32 = 0x0100_0000;
pub const MEM_MAPPED: u32 = 0x0004_0000;
pub const MEM_PRIVATE: u32 = 0x0002_0000;
pub const MEM_FREE: u32 = 0x0001_0000;

/// What the memory at a live thread's start address is now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartMem {
    /// A loaded program file.
    Image,
    /// Private or mapped executable memory: code outside any program file.
    Code,
    /// Freed, or private / mapped memory no longer executable: the thread
    /// runs on, but the code it started in is gone (BATCH4 audit #8).
    Hidden,
    /// Anything else (unexpected type): never guessed.
    Other,
}

/// Pure: `kind` (Type), `state` and `protect` from VirtualQueryEx at the start.
pub fn start_mem(kind: u32, state: u32, protect: u32) -> StartMem {
    if state == MEM_FREE { return StartMem::Hidden; }
    match kind {
        MEM_IMAGE => StartMem::Image,
        MEM_PRIVATE | MEM_MAPPED if protect & 0xF0 == 0 => StartMem::Hidden,
        MEM_PRIVATE | MEM_MAPPED => StartMem::Code,
        _ => StartMem::Other,
    }
}

/// The plain text of a `StartMem::Hidden` start (`hidden_verdict`).
pub const HIDDEN_WHY: &str = "its thread is still running, but the memory it started in has been freed or made non-executable since";

/// The verdict for a live thread whose start memory is gone (severity 85).
pub fn hidden_verdict() -> Verdict { Verdict::Ghost { severity: 85, why: HIDDEN_WHY.to_string() } }

impl Region {
    pub fn kind_text(&self) -> &'static str {
        if self.kind == MEM_MAPPED { "mapped memory" } else { "private memory" }
    }
}

/// (enter, remote address, remote port) from an AFD connect payload; None for
/// anything malformed or not IPv4/IPv6. `ptr` is the pointer size (4 / 8).
pub fn parse_connect(data: &[u8], ptr: usize) -> Option<(bool, String, u16)> {
    let u32_at = |o: usize| data.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let enter = u32_at(0)? == 0;
    let len_at = 8 + 3 * ptr + 8;
    let alen = u32_at(len_at)? as usize;
    let addr = data.get(len_at + 4..len_at + 4 + alen)?;
    let (ip, port) = sockaddr(addr)?;
    Some((enter, ip, port))
}

/// A sockaddr_in / sockaddr_in6 → (address, port).
pub fn sockaddr(a: &[u8]) -> Option<(String, u16)> {
    let family = u16::from_le_bytes([*a.first()?, *a.get(1)?]);
    let port = u16::from_be_bytes([*a.get(2)?, *a.get(3)?]);
    match family {
        2 => { let b = a.get(4..8)?; Some((std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string(), port)) }
        23 => {
            let b: [u8; 16] = a.get(8..24)?.try_into().ok()?;
            let v6 = std::net::Ipv6Addr::from(b);
            // An IPv4-mapped address is the IPv4 peer the sniffer lists.
            Some((v6.to_ipv4_mapped().map_or_else(|| v6.to_string(), |v4| v4.to_string()), port))
        }
        _ => None,
    }
}

/// Known tools that inject into programs on purpose: (module name part, name,
/// their stub's exact first 32 bytes, measured as Administrator on
/// 2026-10-29: identical in all 97 64-bit and both 32-bit processes it had
/// patched). Only that exact stub, alone at the start of its own 4 KB
/// allocation, in a process with the tool's module loaded, is the tool.
const INJECTORS: &[(&str, &str, &[[u8; 32]])] = &[
    ("windhawk", "Windhawk", &[
        [0x48, 0x83, 0xEC, 0x28, 0xE8, 0x20, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x28, 0x48, 0x85, 0xC0,
         0x75, 0x01, 0xC3, 0x48, 0x8D, 0x0D, 0x00, 0x00, 0x00, 0x00, 0x66, 0x81, 0xE1, 0x00, 0xF0, 0x33],
        [0x58, 0x59, 0x6A, 0x00, 0x6A, 0x00, 0x51, 0x50, 0xFF, 0x74, 0x24, 0x0C, 0xFF, 0x74, 0x24, 0x0C,
         0xFF, 0x74, 0x24, 0x0C, 0xE8, 0x20, 0x00, 0x00, 0x00, 0x85, 0xC0, 0x75, 0x03, 0xC2, 0x0C, 0x00],
    ]),
];
const STUB_SIZE: u64 = 0x1000;
/// Runtimes that can start a thread from code they generated (a .NET
/// delegate thunk, a libffi / ctypes closure, LuaJIT): a ghost start in
/// their process is less certain.
const RUNTIMES: &[&str] = &["coreclr.dll", "clr.dll", "mscorwks.dll", "_ctypes.pyd", "libffi", "lua51.dll", "luajit"];

#[derive(Debug, Clone, PartialEq)]
pub enum Verdict {
    /// A known injector's own stub: named, evidence only.
    Injector(&'static str),
    Ghost { severity: u8, why: String },
}

fn file_of(m: &str) -> String { m.rsplit(['\\', '/']).next().unwrap_or(m).to_ascii_lowercase() }

/// Pure: `modules` are the process's loaded module paths.
pub fn judge(r: &Region, modules: &[String]) -> Verdict {
    if r.at_base && r.size == STUB_SIZE {
        for (part, name, stubs) in INJECTORS {
            let loaded = modules.iter().any(|m| file_of(m).contains(part));
            if loaded && stubs.contains(&r.head) { return Verdict::Injector(name); }
        }
    }
    let exec = match r.protect & 0xF0 { 0x10 => "executable", 0x20 => "executable, read-only", 0x40 => "writable and executable", _ => "executable, copy-on-write" };
    let mut why = format!("its thread started in {} ({} KB, {}), not in any program file", r.kind_text(), (r.size / 1024).max(1), exec);
    let runtime = modules.iter().map(|m| file_of(m)).find(|f| RUNTIMES.iter().any(|r| f.contains(r)));
    // Mapped memory or a code-generating runtime: some legitimate software
    // starts threads there — a warning, not a siren.
    let severity = match (&runtime, r.kind == MEM_MAPPED) {
        (Some(rt), _) => { why.push_str(&format!("; {} is loaded, which can start threads from generated code", rt)); 60 }
        (None, true) => 60,
        (None, false) => 85,
    };
    Verdict::Ghost { severity, why }
}

/// The start of thread `tid` in process `pid`, when it is NOT in a loaded
/// image (None: in an image, gone, not this process's thread, created after
/// `at`, not executable, or unreadable — never guessed). `at`: the connect's
/// ETW timestamp (FILETIME, 100 ns since 1601), against thread-ID reuse.
pub fn thread_start_region(pid: u32, tid: u32, at: i64) -> Option<Region> {
    match ffi::thread_start(pid, tid, at, false)? { ThreadStart::Code(r) => Some(r), _ => None }
}

/// Where a thread started: in a program file (its NT path), or in code that
/// isn't part of any (BATCH4 P-3: which code inside a browser opened its
/// password store).
#[derive(Debug, Clone, PartialEq)]
pub enum ThreadStart {
    Image(String),
    Code(Region),
    /// Started exactly at a LoadLibrary export: `CreateRemoteThread(LoadLibraryW,
    /// "evil.dll")`, the classic DLL injection (its DllMain does the work).
    LoadLibrary(&'static str),
    /// Still running, but its start memory was freed or made non-executable
    /// (`StartMem::Hidden`). Only reported when the image path asks.
    Hidden,
}

/// The start of thread `tid` in `pid` (same guards as `thread_start_region`),
/// including the file of an image start. None: gone, reused, unreadable.
pub fn thread_start(pid: u32, tid: u32, at: i64) -> Option<ThreadStart> {
    ffi::thread_start(pid, tid, at, true)
}

#[cfg(windows)]
mod ffi {
    use super::*;

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenThread(access: u32, inherit: i32, tid: u32) -> isize;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
        fn CloseHandle(h: isize) -> i32;
        fn VirtualQueryEx(p: isize, addr: usize, mbi: *mut u8, len: usize) -> usize;
        fn ReadProcessMemory(p: isize, addr: usize, buf: *mut u8, n: usize, read: *mut usize) -> i32;
        fn GetProcessIdOfThread(t: isize) -> u32;
        fn GetThreadTimes(t: isize, creation: *mut i64, exit: *mut i64, kernel: *mut i64, user: *mut i64) -> i32;
        fn K32GetMappedFileNameW(p: isize, addr: usize, name: *mut u16, size: u32) -> u32;
        fn GetModuleHandleA(name: *const u8) -> isize;
        fn GetProcAddress(m: isize, name: *const u8) -> usize;
    }

    /// The LoadLibrary exports (system DLLs load at the same address in every
    /// process of a boot, so our own addresses are everyone's).
    fn load_library_entry(start: usize) -> Option<&'static str> {
        const NAMES: [(&[u8], &str); 4] = [(b"LoadLibraryW\0", "LoadLibraryW"), (b"LoadLibraryA\0", "LoadLibraryA"),
                                            (b"LoadLibraryExW\0", "LoadLibraryExW"), (b"LoadLibraryExA\0", "LoadLibraryExA")];
        for m in [&b"kernel32.dll\0"[..], &b"kernelbase.dll\0"[..]] {
            let h = unsafe { GetModuleHandleA(m.as_ptr()) };
            if h == 0 { continue; }
            for (sym, name) in NAMES {
                if unsafe { GetProcAddress(h, sym.as_ptr()) } == start { return Some(name); }
            }
        }
        None
    }
    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryInformationThread(h: isize, class: u32, info: *mut usize, len: u32, ret: *mut u32) -> i32;
    }

    const THREAD_QUERY_INFORMATION: u32 = 0x40;
    const PROCESS_QUERY_INFORMATION: u32 = 0x400;
    const PROCESS_VM_READ: u32 = 0x10;
    const THREAD_QUERY_SET_WIN32_START_ADDRESS: u32 = 9;
    // MEMORY_BASIC_INFORMATION (x64, C probe 2026-10-29): 48 bytes; AllocationBase @8,
    // RegionSize @24, State @32, Protect @36, Type @40.
    const MBI_SIZE: usize = 48;

    /// `image`: also name the file of an image start (the AFD path skips it:
    /// it runs on every public connect, and only non-image starts matter there).
    pub(super) fn thread_start(pid: u32, tid: u32, at: i64, image: bool) -> Option<ThreadStart> {
        if pid <= 4 || std::mem::size_of::<usize>() != 8 { return None; }
        unsafe {
            let t = OpenThread(THREAD_QUERY_INFORMATION, 0, tid);
            if t == 0 { return None; }
            // The thread that connected: still this process's, and not a newer
            // thread that reused the ID since the connect (~1 s ago).
            let (mut created, mut z1, mut z2, mut z3) = (0i64, 0i64, 0i64, 0i64);
            let same = GetProcessIdOfThread(t) == pid
                && GetThreadTimes(t, &mut created, &mut z1, &mut z2, &mut z3) != 0
                && (at == 0 || created <= at);
            let mut start: usize = 0;
            let st = if same { NtQueryInformationThread(t, THREAD_QUERY_SET_WIN32_START_ADDRESS, &mut start, 8, std::ptr::null_mut()) } else { -1 };
            CloseHandle(t);
            if st != 0 || start == 0 { return None; }
            let p = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid);
            if p == 0 { return None; }
            let mut mbi = [0u8; MBI_SIZE];
            let ok = VirtualQueryEx(p, start, mbi.as_mut_ptr(), MBI_SIZE) == MBI_SIZE;
            let rd = |o: usize| u32::from_le_bytes([mbi[o], mbi[o + 1], mbi[o + 2], mbi[o + 3]]);
            let out = if ok {
                let kind = rd(40);
                let protect = rd(36);
                let mem = start_mem(kind, rd(32), protect);
                if mem == StartMem::Image {
                    if !image { None } else if let Some(n) = load_library_entry(start) { Some(ThreadStart::LoadLibrary(n)) } else {
                        let mut buf = [0u16; 1024];
                        let n = K32GetMappedFileNameW(p, start, buf.as_mut_ptr(), buf.len() as u32) as usize;
                        (n > 0).then(|| ThreadStart::Image(String::from_utf16_lossy(&buf[..n.min(buf.len())])))
                    }
                // The thread is alive (checked above), but the code it started
                // in was freed or made non-executable since.
                } else if mem == StartMem::Hidden { image.then_some(ThreadStart::Hidden)
                } else if mem != StartMem::Code { None } else {
                    let base = usize::from_le_bytes(mbi[8..16].try_into().unwrap_or([0; 8]));
                    let size = u64::from_le_bytes(mbi[24..32].try_into().unwrap_or([0; 8]));
                    let mut head = [0u8; 32];
                    let mut n = 0usize;
                    ReadProcessMemory(p, start, head.as_mut_ptr(), 32, &mut n);
                    Some(ThreadStart::Code(Region { kind, start: start as u64, at_base: start == base, size, protect, head }))
                }
            } else { None };
            CloseHandle(p);
            out
        }
    }
}

#[cfg(not(windows))]
mod ffi {
    use super::ThreadStart;
    pub(super) fn thread_start(_pid: u32, _tid: u32, _at: i64, _image: bool) -> Option<ThreadStart> { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An AFD 1018 payload as the manifest lays it out (x64).
    fn payload(enter: bool, addr: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&(if enter { 0u32 } else { 1 }).to_le_bytes()); // EnterExit
        v.extend_from_slice(&1006u32.to_le_bytes());                       // Location
        v.extend_from_slice(&[0xAA; 8]);                                    // Process
        v.extend_from_slice(&[0xBB; 8]);                                    // Endpoint
        v.extend_from_slice(&[0xCC; 8]);                                    // Buffer
        v.extend_from_slice(&0u32.to_le_bytes());                           // BufferLength
        v.extend_from_slice(&0u32.to_le_bytes());                           // Status
        v.extend_from_slice(&(addr.len() as u32).to_le_bytes());            // AddressLen
        v.extend_from_slice(addr);
        v
    }

    #[test]
    fn connect_payloads_parse_both_families() {
        let v4 = [2u8, 0, 0x01, 0xBB, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(parse_connect(&payload(true, &v4), 8), Some((true, "1.1.1.1".into(), 443)));
        let mut v6 = vec![23u8, 0, 0x00, 0x50, 0, 0, 0, 0];
        v6.extend_from_slice(&"2001:db8::7".parse::<std::net::Ipv6Addr>().unwrap().octets());
        v6.extend_from_slice(&[0, 0, 0, 0]);
        assert_eq!(parse_connect(&payload(false, &v6), 8), Some((false, "2001:db8::7".into(), 80)));
        let mut mapped = vec![23u8, 0, 0x01, 0xBB, 0, 0, 0, 0];
        mapped.extend_from_slice(&"::ffff:8.8.8.8".parse::<std::net::Ipv6Addr>().unwrap().octets());
        assert_eq!(parse_connect(&payload(true, &mapped), 8).map(|x| x.1), Some("8.8.8.8".into()));
        assert_eq!(parse_connect(&payload(true, &[1, 0, 0, 0]), 8), None, "AF_UNIX: not a network peer");
        assert_eq!(parse_connect(&payload(true, &v4)[..40], 8), None, "cut short");
    }

    #[test]
    fn only_a_known_injectors_exact_stub_is_named_anything_else_is_a_ghost() {
        let stub = Region { kind: MEM_PRIVATE, start: 0x1000_0000, at_base: true, size: 0x1000, protect: 0x20, head: INJECTORS[0].2[0] };
        let wh = vec![r"C:\Program Files\Windhawk\Engine\1.5\64\windhawk.dll".to_string()];
        assert_eq!(judge(&stub, &wh), Verdict::Injector("Windhawk"));
        assert_eq!(judge(&Region { head: INJECTORS[0].2[1], ..stub }, &wh), Verdict::Injector("Windhawk"), "the 32-bit stub");
        // Same stub, but Windhawk isn't loaded in this process: a ghost.
        assert!(matches!(judge(&stub, &[]), Verdict::Ghost { severity: 85, .. }));
        // Windhawk loaded, but not its exact stub: an implant starting with the
        // same common "sub rsp" prologue, a start inside the allocation, a bigger region.
        let mut lookalike = stub;
        lookalike.head[4] = 0x90;
        assert!(matches!(judge(&lookalike, &wh), Verdict::Ghost { severity: 85, .. }));
        assert!(matches!(judge(&Region { at_base: false, ..stub }, &wh), Verdict::Ghost { .. }));
        assert!(matches!(judge(&Region { size: 0x40000, ..stub }, &wh), Verdict::Ghost { .. }));
        match judge(&lookalike, &wh) {
            Verdict::Ghost { why, .. } => assert_eq!(why, "its thread started in private memory (4 KB, executable, read-only), not in any program file"),
            v => panic!("{v:?}"),
        }
    }

    /// A live thread's start memory: freed or no longer executable is its own
    /// case, never "the thread had ended" (audit #8).
    #[test]
    fn freed_or_non_executable_start_memory_is_hidden() {
        assert_eq!(start_mem(0, MEM_FREE, 0), StartMem::Hidden, "freed");
        assert_eq!(start_mem(MEM_PRIVATE, 0x1000, 0x04), StartMem::Hidden, "made read-write");
        assert_eq!(start_mem(MEM_MAPPED, 0x1000, 0x02), StartMem::Hidden, "made read-only");
        assert_eq!(start_mem(MEM_PRIVATE, 0x2000, 0), StartMem::Hidden, "decommitted");
        assert_eq!(start_mem(MEM_PRIVATE, 0x1000, 0x20), StartMem::Code);
        assert_eq!(start_mem(MEM_IMAGE, 0x1000, 0x20), StartMem::Image);
        assert_eq!(start_mem(0x123, 0x1000, 0x20), StartMem::Other);
        assert!(matches!(hidden_verdict(), Verdict::Ghost { severity: 85, ref why } if why == HIDDEN_WHY));
    }

    /// Mapped memory, or a runtime that can start threads from generated code:
    /// a warning (60), not a siren.
    #[test]
    fn less_certain_starts_are_a_warning() {
        let r = Region { kind: MEM_PRIVATE, start: 1, at_base: false, size: 0x10000, protect: 0x40, head: [0; 32] };
        let dotnet = vec![r"C:\Program Files\dotnet\shared\Microsoft.NETCore.App\8.0.1\coreclr.dll".to_string()];
        match judge(&r, &dotnet) {
            Verdict::Ghost { severity, why } => { assert_eq!(severity, 60); assert!(why.contains("coreclr.dll is loaded"), "{why}"); }
            v => panic!("{v:?}"),
        }
        assert!(matches!(judge(&Region { kind: MEM_MAPPED, ..r }, &[]), Verdict::Ghost { severity: 60, .. }));
        assert!(matches!(judge(&r, &[]), Verdict::Ghost { severity: 85, .. }));
    }
}
