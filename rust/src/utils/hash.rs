//! SHA-256 via the Windows CNG (BCrypt) API — no crypto crate.
//!
//! Used to fingerprint process binaries for offline IOC matching (`core/ioc.rs`).
//! Matches the project's hand-rolled-FFI style (cf. the `WinVerifyTrust` /
//! `CryptQueryObject` code in `process_resolver.rs`) rather than pulling in a
//! `sha2`/`ring` dependency.

/// Largest file we will hash. Malware samples are effectively never this big;
/// a legit multi-hundred-MB binary is skipped (returns None) rather than
/// stalling the caller.
const MAX_HASH_BYTES: u64 = 128 * 1024 * 1024; // 128 MiB

/// Lowercase-hex SHA-256 of `data`, or None on failure.
#[cfg(windows)]
pub fn sha256_bytes(data: &[u8]) -> Option<String> {
    extern "system" {
        fn BCryptOpenAlgorithmProvider(
            ph_algorithm: *mut isize, psz_alg_id: *const u16,
            psz_impl: *const u16, dw_flags: u32) -> i32;
        fn BCryptCreateHash(
            h_algorithm: isize, ph_hash: *mut isize,
            pb_hash_object: *mut u8, cb_hash_object: u32,
            pb_secret: *mut u8, cb_secret: u32, dw_flags: u32) -> i32;
        fn BCryptHashData(h_hash: isize, pb_input: *const u8, cb_input: u32, dw_flags: u32) -> i32;
        fn BCryptFinishHash(h_hash: isize, pb_output: *mut u8, cb_output: u32, dw_flags: u32) -> i32;
        fn BCryptDestroyHash(h_hash: isize) -> i32;
        fn BCryptCloseAlgorithmProvider(h_algorithm: isize, dw_flags: u32) -> i32;
    }

    // Guard against the u32 length argument overflowing (cap keeps us well under).
    if data.len() > u32::MAX as usize {
        return None;
    }

    // "SHA256" as a NUL-terminated UTF-16 string (BCRYPT_SHA256_ALGORITHM).
    let alg_id: Vec<u16> = "SHA256".encode_utf16().chain(std::iter::once(0)).collect();

    unsafe {
        let mut h_alg: isize = 0;
        if BCryptOpenAlgorithmProvider(&mut h_alg, alg_id.as_ptr(), std::ptr::null(), 0) != 0 {
            return None;
        }
        let mut h_hash: isize = 0;
        if BCryptCreateHash(h_alg, &mut h_hash, std::ptr::null_mut(), 0,
                            std::ptr::null_mut(), 0, 0) != 0 {
            BCryptCloseAlgorithmProvider(h_alg, 0);
            return None;
        }

        let mut ok = BCryptHashData(h_hash, data.as_ptr(), data.len() as u32, 0) == 0;
        let mut digest = [0u8; 32];
        if ok {
            ok = BCryptFinishHash(h_hash, digest.as_mut_ptr(), 32, 0) == 0;
        }

        BCryptDestroyHash(h_hash);
        BCryptCloseAlgorithmProvider(h_alg, 0);

        if ok { Some(to_hex(&digest)) } else { None }
    }
}

#[cfg(not(windows))]
pub fn sha256_bytes(_data: &[u8]) -> Option<String> {
    None
}

/// Lowercase-hex SHA-256 of the file at `path`, or None if the file is missing,
/// empty, larger than `MAX_HASH_BYTES`, or unreadable.
pub fn sha256_file(path: &str) -> Option<String> {
    if path.is_empty() {
        return None;
    }
    let meta = std::fs::metadata(path).ok()?;
    let len = meta.len();
    if len == 0 || len > MAX_HASH_BYTES {
        return None;
    }
    let data = std::fs::read(path).ok()?;
    sha256_bytes(&data)
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn to_hex_pads_and_lowercases() {
        assert_eq!(to_hex(&[0x00, 0x0f, 0xa0, 0xff]), "000fa0ff");
    }

    // The FFI path is compiled + exercised on the Windows test host.
    #[cfg(windows)]
    #[test]
    fn sha256_known_answer_vectors() {
        // NIST/RFC test vectors.
        assert_eq!(
            sha256_bytes(b"abc").unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_bytes(b"").unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[cfg(windows)]
    #[test]
    fn sha256_file_round_trip() {
        let dir = std::env::temp_dir().join("ts_hash_test");
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join("sample.bin");
        std::fs::write(&p, b"abc").unwrap();
        assert_eq!(
            sha256_file(p.to_str().unwrap()).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // Missing file -> None.
        assert!(sha256_file(dir.join("nope.bin").to_str().unwrap()).is_none());
    }
}
