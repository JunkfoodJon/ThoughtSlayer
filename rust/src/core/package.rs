//! Trust for Microsoft Store / MSIX programs, from their *package*.
//!
//! A Store app's executable (e.g. `…\WindowsApps\Microsoft.PhotosLegacy_…\
//! Microsoft.Photos.exe`) usually carries no Authenticode signature of its own
//! and is in no system catalog — Windows' own `Get-AuthenticodeSignature`
//! calls it NotSigned. Its trust comes from the package: the Store (or the
//! Windows image, or a business deployment) signed the package, the AppX
//! deployment service checked that signature and the block map when it
//! installed it, and the `WindowsApps` folder can only be written by that
//! service. Calling these programs "unsigned" was a false alarm that also
//! counted against them in the evidence ledger.
//!
//! `package_signer` grants a signature **only** when all of these hold:
//! 1. the file sits inside `…\WindowsApps\<PackageFullName>\` (no `.`/`..`);
//! 2. Windows reports that exact folder as the staged location of that
//!    package (`GetStagedPackagePathByFullName`) — a folder that merely looks
//!    like one, anywhere else, gets nothing;
//! 3. the package's origin (`GetStagedPackageOrigin`) is Store, Windows
//!    (inbox), line-of-business or developer-signed — never unsigned.
//!
//! The signer says where the trust came from: "Microsoft Corporation (Store
//! package)", "… (sideloaded package)". The publisher is the package
//! identity's (`PackageIdFromFullName`, full information).
//!
//! Local only; the APIs are looked up at run time (GetStagedPackageOrigin
//! lives in kernelbase.dll, not kernel32's import library).

/// Where an installed package came from (`PackageOrigin`, appmodel.h).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Unknown,
    Unsigned,
    Inbox,
    Store,
    DeveloperUnsigned,
    DeveloperSigned,
    LineOfBusiness,
}

impl Origin {
    pub fn from_raw(v: i32) -> Self {
        match v {
            1 => Origin::Unsigned,
            2 => Origin::Inbox,
            3 => Origin::Store,
            4 => Origin::DeveloperUnsigned,
            5 => Origin::DeveloperSigned,
            6 => Origin::LineOfBusiness,
            _ => Origin::Unknown,
        }
    }

    /// How the signer names its source; None = no signature to grant.
    pub fn label(self) -> Option<&'static str> {
        match self {
            Origin::Store           => Some("Store package"),
            Origin::Inbox           => Some("Windows package"),
            Origin::LineOfBusiness  => Some("business-deployed package"),
            Origin::DeveloperSigned => Some("sideloaded package"),
            Origin::Unsigned | Origin::DeveloperUnsigned | Origin::Unknown => None,
        }
    }
}

/// `(package full name, folder)` when `path` lies inside a WindowsApps
/// package folder: `C:\Program Files\WindowsApps\<full name>\…`. Structure
/// only — `package_signer` still asks Windows whether it is real.
pub fn package_folder(path: &str) -> Option<(String, String)> {
    let p = path.trim().replace('/', "\\");
    let p = p.strip_prefix(r"\\?\").unwrap_or(&p).to_string();
    let parts: Vec<&str> = p.split('\\').collect();
    if parts.iter().any(|c| *c == "." || *c == "..") { return None; }
    let i = parts.iter().position(|c| c.eq_ignore_ascii_case("windowsapps"))?;
    let full = *parts.get(i + 1)?;
    // Something must live *inside* the package folder.
    if parts.len() < i + 3 || parts[i + 2..].iter().all(|c| c.is_empty()) { return None; }
    // Name_Version_Arch_ResourceId_PublisherId (ResourceId may be empty).
    if full.split('_').count() != 5 || full.split('_').any(|x| x.contains(char::is_whitespace)) { return None; }
    Some((full.to_string(), parts[..=i + 1].join("\\")))
}

/// "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond" →
/// "Microsoft Corporation". Quoted values (`CN="Contoso, Ltd."`) are kept
/// whole; with no CN, the O= value; failing both, the DN as given.
pub fn publisher_name(dn: &str) -> String {
    let mut rdns: Vec<String> = Vec::new();
    let (mut cur, mut quoted) = (String::new(), false);
    for ch in dn.chars() {
        match ch {
            '"' => { quoted = !quoted; cur.push(ch); }
            ',' if !quoted => { rdns.push(std::mem::take(&mut cur)); }
            _ => cur.push(ch),
        }
    }
    rdns.push(cur);
    let value = |key: &str| rdns.iter().find_map(|r| {
        let (k, v) = r.split_once('=')?;
        k.trim().eq_ignore_ascii_case(key).then(|| v.trim().trim_matches('"').trim().to_string())
    }).filter(|v| !v.is_empty());
    value("CN").or_else(|| value("O")).unwrap_or_else(|| dn.trim().to_string())
}

/// The signer to report for `path` when its trust comes from an installed,
/// signed package — e.g. "Microsoft Corporation (Store package)". None for
/// anything else (see module docs for every condition).
pub fn package_signer(path: &str) -> Option<String> {
    let (full, folder) = package_folder(path)?;
    let (staged, origin, publisher) = ffi::query(&full)?;
    let norm = |s: &str| s.trim().trim_end_matches('\\').replace('/', "\\").to_lowercase();
    let staged = norm(staged.strip_prefix(r"\\?\").unwrap_or(&staged));
    if staged.is_empty() || staged != norm(&folder) { return None; }
    let label = origin.label()?;
    let who = publisher.as_deref().map(publisher_name).filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown publisher".to_string());
    Some(format!("{} ({})", who, label))
}

#[cfg(windows)]
mod ffi {
    use super::Origin;

    type Handle = isize;
    type StagedPathFn = unsafe extern "system" fn(*const u16, *mut u32, *mut u16) -> i32;
    type OriginFn = unsafe extern "system" fn(*const u16, *mut i32) -> i32;
    type IdFn = unsafe extern "system" fn(*const u16, u32, *mut u32, *mut u8) -> i32;

    const ERROR_INSUFFICIENT_BUFFER: i32 = 122;
    const PACKAGE_INFORMATION_FULL: u32 = 0x100;

    /// `PACKAGE_ID` — 48 bytes on x64; publisher @24 (SDK 10.0.26100 probe).
    #[repr(C)]
    pub(super) struct PackageId {
        pub reserved:     u32,
        pub arch:         u32,
        pub version:      u64,
        pub name:         *const u16,
        pub publisher:    *const u16,
        pub resource_id:  *const u16,
        pub publisher_id: *const u16,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleW(name: *const u16) -> Handle;
        fn GetProcAddress(module: Handle, name: *const u8) -> usize;
    }

    fn wide(s: &str) -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() }

    /// Look an export up in kernelbase.dll, then kernel32.dll (both always
    /// loaded). None on a Windows too old to have it.
    pub(super) fn proc(name: &[u8]) -> usize {
        for m in ["kernelbase.dll", "kernel32.dll"] {
            let w = wide(m);
            unsafe {
                let h = GetModuleHandleW(w.as_ptr());
                if h != 0 {
                    let p = GetProcAddress(h, name.as_ptr());
                    if p != 0 { return p; }
                }
            }
        }
        0
    }

    unsafe fn wstr(p: *const u16, max: usize) -> String {
        if p.is_null() { return String::new(); }
        let mut n = 0;
        while n < max && *p.add(n) != 0 { n += 1; }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    }

    /// (staged folder, origin, publisher DN) of an installed package.
    pub(super) fn query(full: &str) -> Option<(String, Origin, Option<String>)> {
        let (fp, fo, fi) = (proc(b"GetStagedPackagePathByFullName\0"),
                            proc(b"GetStagedPackageOrigin\0"),
                            proc(b"PackageIdFromFullName\0"));
        if fp == 0 || fo == 0 { return None; }
        let name = wide(full);
        unsafe {
            let staged_path: StagedPathFn = std::mem::transmute::<usize, StagedPathFn>(fp);
            let mut len: u32 = 0;
            let rc = staged_path(name.as_ptr(), &mut len, std::ptr::null_mut());
            if rc != ERROR_INSUFFICIENT_BUFFER || len == 0 || len > 32_768 { return None; }
            let mut buf = vec![0u16; len as usize];
            if staged_path(name.as_ptr(), &mut len, buf.as_mut_ptr()) != 0 { return None; }
            let staged = wstr(buf.as_ptr(), buf.len());

            let origin_fn: OriginFn = std::mem::transmute::<usize, OriginFn>(fo);
            let mut raw: i32 = 0;
            if origin_fn(name.as_ptr(), &mut raw) != 0 { return None; }
            let origin = Origin::from_raw(raw);

            let mut publisher = None;
            if fi != 0 {
                let id_fn: IdFn = std::mem::transmute::<usize, IdFn>(fi);
                let mut blen: u32 = 0;
                let rc = id_fn(name.as_ptr(), PACKAGE_INFORMATION_FULL, &mut blen, std::ptr::null_mut());
                if rc == ERROR_INSUFFICIENT_BUFFER && blen as usize >= std::mem::size_of::<PackageId>() && blen < 65_536 {
                    // u64 backing: the PACKAGE_ID at the front holds pointers.
                    let mut idbuf = vec![0u64; (blen as usize).div_ceil(8)];
                    if id_fn(name.as_ptr(), PACKAGE_INFORMATION_FULL, &mut blen, idbuf.as_mut_ptr() as *mut u8) == 0 {
                        let id = &*(idbuf.as_ptr() as *const PackageId);
                        // The strings live inside the same buffer; bound the read to it.
                        let start = idbuf.as_ptr() as usize;
                        let end = start + idbuf.len() * 8;
                        let p = id.publisher as usize;
                        if p >= start && p < end && p % 2 == 0 {
                            publisher = Some(wstr(id.publisher, (end - p) / 2));
                        }
                    }
                }
            }
            Some((staged, origin, publisher))
        }
    }
}

#[cfg(not(windows))]
mod ffi {
    pub(super) fn query(_full: &str) -> Option<(String, super::Origin, Option<String>)> { None }
}

/// Test helper: (full name, staged folder) of the first installed package of
/// `family` ("Microsoft.WindowsStore_8wekyb3d8bbwe"), if any.
#[cfg(all(test, windows))]
pub(crate) fn installed_package_of_family(family: &str) -> Option<(String, String)> {
    type ByFamily = unsafe extern "system" fn(*const u16, *mut u32, *mut *mut u16, *mut u32, *mut u16) -> i32;
    let f = ffi::proc(b"GetPackagesByPackageFamily\0");
    if f == 0 { return None; }
    let by_family: ByFamily = unsafe { std::mem::transmute::<usize, ByFamily>(f) };
    let w: Vec<u16> = family.encode_utf16().chain(std::iter::once(0)).collect();
    let (mut count, mut blen) = (0u32, 0u32);
    let full = unsafe {
        by_family(w.as_ptr(), &mut count, std::ptr::null_mut(), &mut blen, std::ptr::null_mut());
        if count == 0 || blen == 0 { return None; }
        let mut names = vec![std::ptr::null_mut::<u16>(); count as usize];
        let mut buf = vec![0u16; blen as usize];
        if by_family(w.as_ptr(), &mut count, names.as_mut_ptr(), &mut blen, buf.as_mut_ptr()) != 0 || names[0].is_null() {
            return None;
        }
        let mut n = 0;
        while *names[0].add(n) != 0 { n += 1; }
        String::from_utf16_lossy(std::slice::from_raw_parts(names[0], n))
    };
    let (staged, _, _) = ffi::query(&full)?;
    Some((full, staged))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_folders_are_recognised_structurally() {
        let f = package_folder(r"C:\Program Files\WindowsApps\Microsoft.Photos_1.0.0.0_x64__8wekyb3d8bbwe\Photos.exe");
        assert_eq!(f, Some(("Microsoft.Photos_1.0.0.0_x64__8wekyb3d8bbwe".into(),
                            r"C:\Program Files\WindowsApps\Microsoft.Photos_1.0.0.0_x64__8wekyb3d8bbwe".into())));
        assert!(package_folder(r"D:\WindowsApps\Vendor.App_2.0.0.0_neutral_~_abcdefghijklm\bin\app.exe").is_some());
        assert!(package_folder(r"\\?\C:\Program Files\WindowsApps\A.B_1.0.0.0_x64__8wekyb3d8bbwe\a.exe").is_some());
        // Traversal out of the folder, nothing inside it, not a full name.
        assert!(package_folder(r"C:\Program Files\WindowsApps\A.B_1.0.0.0_x64__8wek\..\..\Temp\x.exe").is_none());
        assert!(package_folder(r"C:\Program Files\WindowsApps\A.B_1.0.0.0_x64__8wekyb3d8bbwe").is_none());
        assert!(package_folder(r"C:\Program Files\WindowsApps\NotAPackage\x.exe").is_none());
        assert!(package_folder(r"C:\Program Files\Google\Chrome\chrome.exe").is_none());
        assert!(package_folder("").is_none());
    }

    #[test]
    fn publisher_names_come_from_the_dn() {
        assert_eq!(publisher_name("CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"),
                   "Microsoft Corporation");
        assert_eq!(publisher_name(r#"CN="Contoso, Ltd.", O=Contoso"#), "Contoso, Ltd.");
        assert_eq!(publisher_name("O=Fabrikam, C=US"), "Fabrikam");
        assert_eq!(publisher_name("cn = Spotify AB"), "Spotify AB");
        assert_eq!(publisher_name("Plain Name"), "Plain Name");
    }

    #[test]
    fn only_signed_origins_grant_a_signature() {
        assert_eq!(Origin::from_raw(3).label(), Some("Store package"));
        assert_eq!(Origin::from_raw(2).label(), Some("Windows package"));
        assert_eq!(Origin::from_raw(5).label(), Some("sideloaded package"));
        assert_eq!(Origin::from_raw(6).label(), Some("business-deployed package"));
        for raw in [0, 1, 4, 99] { assert_eq!(Origin::from_raw(raw).label(), None, "{raw}"); }
    }

    /// Live: a real installed package on this machine verifies; the same
    /// package name in a lookalike folder, or a forged publisher id, doesn't.
    #[cfg(windows)]
    #[test]
    fn live_installed_package_verifies_and_lookalikes_do_not() {
        // Families present on practically every Windows 10/11 install.
        let families = ["Microsoft.WindowsStore_8wekyb3d8bbwe", "Microsoft.DesktopAppInstaller_8wekyb3d8bbwe",
                        "Microsoft.WindowsCalculator_8wekyb3d8bbwe", "Microsoft.WindowsNotepad_8wekyb3d8bbwe",
                        "Microsoft.PhotosLegacy_8wekyb3d8bbwe", "Microsoft.Windows.Photos_8wekyb3d8bbwe"];
        let full = families.iter().find_map(|f| installed_package_of_family(f)).map(|(full, _)| full);
        let Some(full) = full else {
            eprintln!("no common Store package installed here \u{2014} live half skipped");
            return;
        };
        let (staged, origin, publisher) = ffi::query(&full).expect("installed package answers");
        let inside = format!(r"{}\AppxManifest.xml", staged.trim_end_matches('\\'));
        let signer = package_signer(&inside).expect("a file inside a real package is trusted");
        assert!(signer.contains("Microsoft"), "{signer} / {publisher:?}");
        assert!(signer.ends_with("package)"), "says where the trust came from: {signer}");
        assert!(origin.label().is_some());
        // The same full name in a folder the user controls: refused.
        let fake = format!(r"C:\Users\Public\WindowsApps\{}\evil.exe", full);
        assert!(package_signer(&fake).is_none(), "lookalike folder");
        // Forged publisher id: Windows doesn't know it.
        let mut parts: Vec<&str> = full.split('_').collect();
        parts[4] = "aaaaaaaaaaaaa";
        let forged = format!(r"C:\Program Files\WindowsApps\{}\x.exe", parts.join("_"));
        assert!(package_signer(&forged).is_none(), "unknown package");
    }

    #[cfg(windows)]
    #[test]
    fn package_id_layout_matches_sdk() {
        assert_eq!(std::mem::size_of::<ffi::PackageId>(), 48);
        let id = std::mem::MaybeUninit::<ffi::PackageId>::uninit();
        let base = id.as_ptr() as usize;
        let publisher = unsafe { std::ptr::addr_of!((*id.as_ptr()).publisher) } as usize;
        assert_eq!(publisher - base, 24);
    }
}
