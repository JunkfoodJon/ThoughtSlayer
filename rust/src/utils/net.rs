//! Network utility functions for IP classification and formatting.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use ipnet::IpNet;

// ── RFC 1918 Private IPv4 ──────────────────────────────────────────

const PRIVATE_V4: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
];

// ── Special-use / non-routable IPv4 (RFC 5735, RFC 6890) ───────────

const SPECIAL_V4: &[&str] = &[
    "0.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "255.255.255.255/32",
];

// ── Special-use IPv6 ───────────────────────────────────────────────

const SPECIAL_V6: &[&str] = &[
    "::1/128",
    "::/128",
    "::ffff:0:0/96",
    // Not here: 64:ff9b::/96 (NAT64), 2002::/16 (6to4) and 2001::/23
    // (Teredo). Those wrap a PUBLIC host; listing them made every such peer
    // "local", so FRIEND, before any list or detector looked at it.
    "100::/64",
    "2001:db8::/32",
    "2001:10::/28",
    "fe80::/10",
    "ff00::/8",
];

// ── Normalize ──────────────────────────────────────────────────────

/// Normalize an IP string, stripping zone IDs and converting
/// IPv6-mapped IPv4 to plain IPv4.
pub fn normalize_ip(ip_str: &str) -> String {
    let trimmed = ip_str.split('%').next().unwrap_or(ip_str).trim();
    match trimmed.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.to_string();
            }
            v6.to_string()
        }
        Ok(addr) => addr.to_string(),
        Err(_) => trimmed.to_string(),
    }
}

// ── Classification functions ───────────────────────────────────────

fn addr_in_any(addr: IpAddr, cidrs: &[&str]) -> bool {
    for cidr in cidrs {
        if let Ok(net) = cidr.parse::<IpNet>() {
            if net.contains(&addr) {
                return true;
            }
        }
    }
    false
}

/// True if the IP is in an RFC-1918 private range.
pub fn is_private_ip(ip_str: &str) -> bool {
    let norm = normalize_ip(ip_str);
    match norm.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => addr_in_any(IpAddr::V4(v4), PRIVATE_V4),
        Ok(IpAddr::V6(v6)) => {
            // IPv6 ULA (fc00::/7) and link-local (fe80::/10)
            let segs = v6.segments();
            (segs[0] & 0xfe00) == 0xfc00 || (segs[0] & 0xffc0) == 0xfe80
        }
        Err(_) => false,
    }
}

/// True if the IP is any special-use / non-routable address.
pub fn is_reserved_ip(ip_str: &str) -> bool {
    let norm = normalize_ip(ip_str);
    match norm.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => addr_in_any(IpAddr::V4(v4), SPECIAL_V4),
        Ok(IpAddr::V6(v6)) => addr_in_any(IpAddr::V6(v6), SPECIAL_V6),
        Err(_) => false,
    }
}

/// True if the IP is private or any special-use / non-routable.
pub fn is_local_ip(ip_str: &str) -> bool {
    is_private_ip(ip_str) || is_reserved_ip(ip_str)
}

/// True only for genuine globally-routable public addresses.
#[allow(dead_code)] // IP-utility library surface, kept for completeness
pub fn is_globally_routable(ip_str: &str) -> bool {
    let norm = normalize_ip(ip_str);
    match norm.parse::<IpAddr>() {
        Ok(addr) => {
            !addr.is_loopback()
                && !addr.is_multicast()
                && !addr.is_unspecified()
                && !is_local_ip(ip_str)
        }
        Err(_) => false,
    }
}

/// Check if an IP address is within a CIDR range.
pub fn ip_in_cidr(ip_str: &str, cidr: &str) -> bool {
    let norm = normalize_ip(ip_str);
    let addr: IpAddr = match norm.parse() {
        Ok(a) => a,
        Err(_) => return false,
    };
    let net: IpNet = match cidr.parse() {
        Ok(n) => n,
        Err(_) => return false,
    };
    net.contains(&addr)
}

// ── Formatting ─────────────────────────────────────────────────────

/// Format byte count to human-readable string.
pub fn format_bytes(mut num: f64) -> String {
    for unit in &["B", "KB", "MB", "GB"] {
        if num.abs() < 1024.0 {
            return if *unit == "B" {
                format!("{} B", num as u64)
            } else {
                format!("{:.1} {}", num, unit)
            };
        }
        num /= 1024.0;
    }
    format!("{:.1} TB", num)
}

/// Format seconds to compact human-readable duration.
pub fn format_duration(seconds: f64) -> String {
    let s = seconds as u64;
    if s < 60 {
        format!("{}s", s)
    } else if s < 3600 {
        format!("{}m {}s", s / 60, s % 60)
    } else {
        let h = s / 3600;
        let m = (s % 3600) / 60;
        format!("{}h {}m", h, m)
    }
}

/// Return human-readable category for an IP address.
#[allow(dead_code)] // IP-utility library surface, kept for completeness
pub fn classify_ip_type(ip_str: &str) -> &'static str {
    let norm = normalize_ip(ip_str);
    match norm.parse::<IpAddr>() {
        Ok(addr) => {
            if addr.is_loopback()    { return "loopback"; }
            if addr.is_unspecified() { return "unspecified"; }
            if addr.is_multicast()   { return "multicast"; }
            if is_reserved_ip(ip_str) { return "special-use"; }
            if is_private_ip(ip_str)  { return "private-lan"; }
            "public"
        }
        Err(_) => "invalid",
    }
}

/// Convert a raw u32 from Windows API to an Ipv4Addr.
/// The raw value stores octets in network byte order in native u32.
pub fn ipv4_from_raw(raw: u32) -> Ipv4Addr {
    let bytes = raw.to_ne_bytes();
    Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3])
}

/// Convert a raw 16-byte array from the Windows IPv6 TCP table to an Ipv6Addr.
pub fn ipv6_from_raw(bytes: [u8; 16]) -> Ipv6Addr {
    Ipv6Addr::from(bytes)
}

/// Convert a raw port DWORD from Windows API to u16.
/// The port is stored in network byte order in the low 16 bits.
pub fn port_from_raw(raw: u32) -> u16 {
    u16::from_be(raw as u16)
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transition_addresses_wrap_public_hosts() {
        // NAT64, 6to4, Teredo: the peer behind them is on the internet.
        for ip in ["64:ff9b::808:808", "2002:808:808::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2"] {
            assert!(!is_local_ip(ip), "{ip} must not read as local");
        }
        assert!(is_local_ip("fe80::1"));
        assert!(is_local_ip("::1"));
    }

    #[test]
    fn normalize_strips_zone_and_maps_v4() {
        assert_eq!(normalize_ip("::ffff:1.2.3.4"), "1.2.3.4");
        assert_eq!(normalize_ip("fe80::1%eth0"), "fe80::1");
        assert_eq!(normalize_ip("  8.8.8.8  "), "8.8.8.8");
        assert_eq!(normalize_ip("not-an-ip"), "not-an-ip");
    }

    #[test]
    fn private_ranges() {
        for ip in ["10.0.0.1", "172.16.5.5", "172.31.255.1", "192.168.1.1"] {
            assert!(is_private_ip(ip), "{ip} should be private");
        }
        for ip in ["8.8.8.8", "172.32.0.1", "1.1.1.1", "44.7.8.9"] {
            assert!(!is_private_ip(ip), "{ip} should NOT be private");
        }
        // IPv6 ULA + link-local
        assert!(is_private_ip("fc00::1"));
        assert!(is_private_ip("fe80::1"));
        assert!(!is_private_ip("2606:4700::1111"));
    }

    #[test]
    fn reserved_and_local() {
        for ip in ["127.0.0.1", "169.254.1.1", "224.0.0.1", "0.0.0.0"] {
            assert!(is_reserved_ip(ip), "{ip} should be reserved");
        }
        assert!(!is_reserved_ip("8.8.8.8"));
        assert!(is_local_ip("10.0.0.1"));
        assert!(is_local_ip("127.0.0.1"));
        assert!(!is_local_ip("8.8.8.8"));
    }

    #[test]
    fn globally_routable() {
        assert!(is_globally_routable("8.8.8.8"));
        assert!(is_globally_routable("2606:4700::1111"));
        assert!(!is_globally_routable("10.0.0.1"));
        assert!(!is_globally_routable("127.0.0.1"));
        assert!(!is_globally_routable("garbage"));
    }

    #[test]
    fn cidr_containment() {
        assert!(ip_in_cidr("1.2.3.4", "1.2.0.0/16"));
        assert!(!ip_in_cidr("1.3.0.1", "1.2.0.0/16"));
        assert!(ip_in_cidr("10.5.6.7", "10.0.0.0/8"));
        // Malformed inputs never panic, just return false.
        assert!(!ip_in_cidr("1.2.3.4", "not-a-cidr"));
        assert!(!ip_in_cidr("bad", "1.0.0.0/8"));
    }

    #[test]
    fn classify_types() {
        assert_eq!(classify_ip_type("8.8.8.8"), "public");
        assert_eq!(classify_ip_type("10.0.0.1"), "private-lan");
        assert_eq!(classify_ip_type("127.0.0.1"), "loopback");
        assert_eq!(classify_ip_type("224.0.0.1"), "multicast");
        assert_eq!(classify_ip_type("not-an-ip"), "invalid");
    }

    #[test]
    fn raw_conversions() {
        // ipv4_from_raw reads native-endian octet order.
        let raw = u32::from_ne_bytes([1, 2, 3, 4]);
        assert_eq!(ipv4_from_raw(raw), Ipv4Addr::new(1, 2, 3, 4));
        // port_from_raw undoes network byte order from the low word.
        assert_eq!(port_from_raw((80u16.to_be()) as u32), 80);
        assert_eq!(port_from_raw((443u16.to_be()) as u32), 443);
    }

    #[test]
    fn formatting() {
        assert_eq!(format_bytes(512.0), "512 B");
        assert_eq!(format_bytes(1536.0), "1.5 KB");
        assert_eq!(format_duration(45.0), "45s");
        assert_eq!(format_duration(90.0), "1m 30s");
        assert_eq!(format_duration(3661.0), "1h 1m");
    }
}
