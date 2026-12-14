//! Kernel ↔ user-mode IOCTL contract for the WFP callout driver (`ts_wfp.sys`).
//!
//! This module is the **single source of truth** for the wire format the kernel
//! driver and the user-mode [`crate::core::kernel_link`] exchange over
//! `DeviceIoControl`. The C header `driver/ts_wfp/ts_wfp.h` mirrors every
//! layout here field-for-field, and a C probe (`driver/ts_wfp/probe`) will
//! `static_assert` each `sizeof`/`offsetof` against these numbers — the same
//! "verify the FFI layout with a compiled probe, never hand arithmetic"
//! discipline that made `core/etw.rs` reliable (see `AGENT_CONTEXT.md`, ETW).
//!
//! Everything here is **pure byte-shuffling** — no Windows FFI, no I/O — so the
//! entire contract is unit-testable on any platform, offline, with no WDK and
//! no driver present. That is what lets Phase A (the whole user-mode side) be
//! built and validated before a single line of the `.sys` is compiled.
//!
//! ## Wire conventions
//! - Little-endian (x64), field offsets are the **natural C layout** (no
//!   `#pragma pack`) so the kernel struct needs no packing pragma and takes no
//!   misaligned-access penalty. Trailing tail padding to an 8-byte multiple is
//!   included in the canonical size but ignored on decode.
//! - IPv4 addresses occupy the first 4 bytes of the 16-byte address field with
//!   `family == 4`; IPv6 uses all 16 with `family == 6`.
//! - Ports are host byte order here (the driver already has them native from
//!   `inFixedValues`); IP bytes are network order (big-endian, as on the wire).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::core::models::ConnectionKey;

// ── Device / IOCTL codes ────────────────────────────────────────────
//
// CTL_CODE(DeviceType, Function, Method, Access):
//   (DeviceType << 16) | (Access << 14) | (Function << 2) | Method
// DeviceType = FILE_DEVICE_UNKNOWN (0x22), Method = METHOD_BUFFERED (0),
// Access = FILE_WRITE_ACCESS (2) — the control device is Administrators-only.

const FILE_DEVICE_UNKNOWN: u32 = 0x0000_0022;
const METHOD_BUFFERED: u32 = 0;
const FILE_WRITE_ACCESS: u32 = 2;

const fn ctl_code(function: u32) -> u32 {
    (FILE_DEVICE_UNKNOWN << 16) | (FILE_WRITE_ACCESS << 14) | (function << 2) | METHOD_BUFFERED
}

/// Inverted call: user-mode parks this; the driver completes it with a
/// [`TsConnectEvent`] when a connect needs a verdict.
pub const IOCTL_TS_GET_EVENT: u32 = ctl_code(0x800);
/// User-mode → driver: release a pended connect (permit / block).
pub const IOCTL_TS_SET_VERDICT: u32 = ctl_code(0x801);
/// User-mode → driver: replace the synced known-bad IP set (fast inline block).
pub const IOCTL_TS_SET_BLOCKLIST: u32 = ctl_code(0x802);
/// User-mode → driver: replace the synced known-good IP set (fast inline permit).
pub const IOCTL_TS_SET_ALLOWLIST: u32 = ctl_code(0x803);
/// User-mode → driver: set operating mode + watchdog timeout.
pub const IOCTL_TS_SET_MODE: u32 = ctl_code(0x804);
/// Driver → user-mode: counters for the UI.
pub const IOCTL_TS_GET_STATS: u32 = ctl_code(0x805);

// ── Verdict / mode enums (wire values are stable) ───────────────────

/// A wire verdict action.
pub const ACTION_PERMIT: u32 = 0;
pub const ACTION_BLOCK: u32 = 1;

/// `TsVerdict.flags` bit: persist this decision (write an allow/deny rule).
pub const VERDICT_FLAG_REMEMBER: u32 = 0x1;

/// Driver operating posture.
///
/// The default is [`KernelMode::Observe`] — and that is not merely a safety
/// default. **Blocking a connection is observable to whatever opened it**
/// (its `connect()` fails or stalls), so enforcement is the act that reveals
/// the monitor's presence. Observe mode captures kernel-granular connect
/// intelligence *without* tipping anything off; Enforce consciously trades
/// that stealth for protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelMode {
    /// Log the verdict the driver *would* apply, but always permit on the wire.
    /// Stealthy: nothing on the box can tell a decision was made.
    Observe,
    /// Apply verdicts: known-bad is dropped inline, "ask" cases are pended.
    Enforce,
    /// Driver loaded but inert — permits everything, no logging. A kill-switch.
    Bypass,
}

impl KernelMode {
    pub fn to_wire(self) -> u32 {
        match self {
            KernelMode::Observe => 0,
            KernelMode::Enforce => 1,
            KernelMode::Bypass => 2,
        }
    }
    pub fn from_wire(v: u32) -> Self {
        match v {
            1 => KernelMode::Enforce,
            2 => KernelMode::Bypass,
            _ => KernelMode::Observe,
        }
    }

    /// Parse a config-file mode name (case-insensitive). Anything unrecognised
    /// falls back to the safe/stealthy default so a typo can never silently
    /// arm enforcement.
    pub fn from_config_name(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "enforce" => KernelMode::Enforce,
            "bypass" => KernelMode::Bypass,
            _ => KernelMode::Observe,
        }
    }

    /// Stable lowercase name for config files / logs.
    pub fn config_name(self) -> &'static str {
        match self {
            KernelMode::Observe => "observe",
            KernelMode::Enforce => "enforce",
            KernelMode::Bypass => "bypass",
        }
    }
}

// ── TsConnectEvent (driver → user-mode) ─────────────────────────────
//
// Natural C layout (u64 first ⇒ 8-byte struct alignment ⇒ 56-byte sizeof):
//   req_id u64 @0 · pid u32 @8 · lport u16 @12 · rport u16 @14 ·
//   family u8 @16 · proto u8 @17 · flags u16 @18 · local[16] @20 ·
//   remote[16] @36 · (tail pad @52..56)

/// One outbound-connect decision request from the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TsConnectEvent {
    pub req_id: u64,
    pub pid: u32,
    pub lport: u16,
    pub rport: u16,
    pub family: u8, // 4 | 6
    pub proto: u8,  // 6 = TCP, 17 = UDP
    pub flags: u16, // reserved
    pub local: [u8; 16],
    pub remote: [u8; 16],
}

impl TsConnectEvent {
    /// Minimum meaningful bytes (fields, excluding tail pad).
    pub const MIN_LEN: usize = 52;
    /// Canonical C `sizeof` (8-byte aligned).
    pub const SIZE: usize = 56;

    pub fn encode(&self) -> Vec<u8> {
        let mut b = vec![0u8; Self::SIZE];
        b[0..8].copy_from_slice(&self.req_id.to_le_bytes());
        b[8..12].copy_from_slice(&self.pid.to_le_bytes());
        b[12..14].copy_from_slice(&self.lport.to_le_bytes());
        b[14..16].copy_from_slice(&self.rport.to_le_bytes());
        b[16] = self.family;
        b[17] = self.proto;
        b[18..20].copy_from_slice(&self.flags.to_le_bytes());
        b[20..36].copy_from_slice(&self.local);
        b[36..52].copy_from_slice(&self.remote);
        b
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < Self::MIN_LEN {
            return None;
        }
        let mut local = [0u8; 16];
        let mut remote = [0u8; 16];
        local.copy_from_slice(&b[20..36]);
        remote.copy_from_slice(&b[36..52]);
        Some(Self {
            req_id: u64::from_le_bytes(b[0..8].try_into().ok()?),
            pid: u32::from_le_bytes(b[8..12].try_into().ok()?),
            lport: u16::from_le_bytes(b[12..14].try_into().ok()?),
            rport: u16::from_le_bytes(b[14..16].try_into().ok()?),
            family: b[16],
            proto: b[17],
            flags: u16::from_le_bytes(b[18..20].try_into().ok()?),
            local,
            remote,
        })
    }

    fn addr(family: u8, raw: &[u8; 16]) -> IpAddr {
        if family == 6 {
            IpAddr::V6(Ipv6Addr::from(*raw))
        } else {
            IpAddr::V4(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]))
        }
    }

    pub fn local_ip(&self) -> IpAddr {
        Self::addr(self.family, &self.local)
    }
    pub fn remote_ip(&self) -> IpAddr {
        Self::addr(self.family, &self.remote)
    }

    /// Build the app-domain [`ConnectionKey`] this event refers to. The string
    /// forms match `sniffer.rs`/`etw.rs` (canonical `IpAddr` display, protocol
    /// uppercased) so the key collides with records the poller already created.
    pub fn connection_key(&self) -> ConnectionKey {
        let proto = match self.proto {
            17 => "UDP",
            _ => "TCP",
        };
        ConnectionKey {
            protocol: proto.to_string(),
            local_addr: self.local_ip().to_string(),
            local_port: self.lport,
            remote_addr: self.remote_ip().to_string(),
            remote_port: self.rport,
            owner: ConnectionKey::owner_for(proto, self.pid),
        }
    }
}

// ── TsVerdict (user-mode → driver) ──────────────────────────────────
//   req_id u64 @0 · action u32 @8 · flags u32 @12 ⇒ sizeof 16

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TsVerdict {
    pub req_id: u64,
    pub action: u32,
    pub flags: u32,
}

impl TsVerdict {
    pub const SIZE: usize = 16;

    pub fn new(req_id: u64, block: bool, remember: bool) -> Self {
        Self {
            req_id,
            action: if block { ACTION_BLOCK } else { ACTION_PERMIT },
            flags: if remember { VERDICT_FLAG_REMEMBER } else { 0 },
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut b = vec![0u8; Self::SIZE];
        b[0..8].copy_from_slice(&self.req_id.to_le_bytes());
        b[8..12].copy_from_slice(&self.action.to_le_bytes());
        b[12..16].copy_from_slice(&self.flags.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            req_id: u64::from_le_bytes(b[0..8].try_into().ok()?),
            action: u32::from_le_bytes(b[8..12].try_into().ok()?),
            flags: u32::from_le_bytes(b[12..16].try_into().ok()?),
        })
    }
}

// ── TsIp (list element, user-mode → driver) ─────────────────────────
//   family u8 @0 · pad[3] @1 · addr[16] @4 ⇒ sizeof 20

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TsIp {
    pub family: u8,
    pub addr: [u8; 16],
}

impl TsIp {
    pub const SIZE: usize = 20;

    pub fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => {
                let mut addr = [0u8; 16];
                addr[0..4].copy_from_slice(&v4.octets());
                Self { family: 4, addr }
            }
            IpAddr::V6(v6) => Self { family: 6, addr: v6.octets() },
        }
    }

    pub fn encode_into(&self, b: &mut Vec<u8>) {
        b.push(self.family);
        b.extend_from_slice(&[0u8; 3]); // pad
        b.extend_from_slice(&self.addr);
    }
}

/// Encode a list of IPs as a contiguous `TsIp[]` buffer.
pub fn encode_ip_list(ips: &[IpAddr]) -> Vec<u8> {
    let mut b = Vec::with_capacity(ips.len() * TsIp::SIZE);
    for &ip in ips {
        TsIp::from_ip(ip).encode_into(&mut b);
    }
    b
}

// ── TsMode (user-mode → driver) ─────────────────────────────────────
//   mode u32 @0 · timeout_ms u32 @4 ⇒ sizeof 8

pub fn encode_mode(mode: KernelMode, timeout_ms: u32) -> Vec<u8> {
    let mut b = vec![0u8; 8];
    b[0..4].copy_from_slice(&mode.to_wire().to_le_bytes());
    b[4..8].copy_from_slice(&timeout_ms.to_le_bytes());
    b
}

// ── TsStats (driver → user-mode) ────────────────────────────────────
//   six u64 counters ⇒ sizeof 48

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TsStats {
    pub classified: u64,
    pub blocked: u64,
    pub permitted: u64,
    pub pended: u64,
    pub timed_out: u64,
    pub dropped: u64,
}

impl TsStats {
    pub const SIZE: usize = 48;

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < Self::SIZE {
            return None;
        }
        let rd = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
        Some(Self {
            classified: rd(0),
            blocked: rd(8),
            permitted: rd(16),
            pended: rd(24),
            timed_out: rd(32),
            dropped: rd(40),
        })
    }

    #[cfg(test)]
    pub fn encode(&self) -> Vec<u8> {
        let mut b = vec![0u8; Self::SIZE];
        for (i, v) in [
            self.classified, self.blocked, self.permitted,
            self.pended, self.timed_out, self.dropped,
        ]
        .iter()
        .enumerate()
        {
            b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
        }
        b
    }
}

// ── Tests ────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctl_codes_match_hand_computed_values() {
        // (0x22<<16)|(2<<14)|(fn<<2)|0
        assert_eq!(IOCTL_TS_GET_EVENT, 0x0022_0000 | (2 << 14) | (0x800 << 2));
        assert_eq!(IOCTL_TS_SET_VERDICT, 0x0022_0000 | (2 << 14) | (0x801 << 2));
        assert_eq!(IOCTL_TS_GET_STATS, 0x0022_0000 | (2 << 14) | (0x805 << 2));
        // All six codes are distinct.
        let all = [
            IOCTL_TS_GET_EVENT, IOCTL_TS_SET_VERDICT, IOCTL_TS_SET_BLOCKLIST,
            IOCTL_TS_SET_ALLOWLIST, IOCTL_TS_SET_MODE, IOCTL_TS_GET_STATS,
        ];
        let unique: std::collections::HashSet<u32> = all.iter().copied().collect();
        assert_eq!(unique.len(), all.len(), "IOCTL codes must be unique");
    }

    #[test]
    fn connect_event_sizes_are_the_pinned_contract() {
        assert_eq!(TsConnectEvent::SIZE, 56);
        assert_eq!(TsConnectEvent::MIN_LEN, 52);
        assert_eq!(TsVerdict::SIZE, 16);
        assert_eq!(TsIp::SIZE, 20);
        assert_eq!(TsStats::SIZE, 48);
    }

    #[test]
    fn connect_event_roundtrips_v4() {
        let ev = TsConnectEvent {
            req_id: 0xDEAD_BEEF_0000_0001,
            pid: 4242,
            lport: 51000,
            rport: 443,
            family: 4,
            proto: 6,
            flags: 0,
            local: {
                let mut a = [0u8; 16];
                a[0..4].copy_from_slice(&[192, 168, 1, 20]);
                a
            },
            remote: {
                let mut a = [0u8; 16];
                a[0..4].copy_from_slice(&[93, 184, 216, 34]);
                a
            },
        };
        let bytes = ev.encode();
        assert_eq!(bytes.len(), TsConnectEvent::SIZE);
        assert_eq!(TsConnectEvent::decode(&bytes), Some(ev.clone()));

        let key = ev.connection_key();
        assert_eq!(key.protocol, "TCP");
        assert_eq!(key.local_addr, "192.168.1.20");
        assert_eq!(key.local_port, 51000);
        assert_eq!(key.remote_addr, "93.184.216.34");
        assert_eq!(key.remote_port, 443);
    }

    #[test]
    fn connect_event_roundtrips_v6_and_udp() {
        let v6 = Ipv6Addr::new(0x2606, 0x2800, 0x220, 1, 0x248, 0x1893, 0x25c8, 0x1946);
        let ev = TsConnectEvent {
            req_id: 7,
            pid: 1,
            lport: 5353,
            rport: 5353,
            family: 6,
            proto: 17,
            flags: 0,
            local: Ipv6Addr::LOCALHOST.octets(),
            remote: v6.octets(),
        };
        let back = TsConnectEvent::decode(&ev.encode()).unwrap();
        assert_eq!(back, ev);
        let key = back.connection_key();
        assert_eq!(key.protocol, "UDP");
        assert_eq!(key.remote_addr, v6.to_string());
    }

    #[test]
    fn decode_rejects_short_buffers_but_accepts_min_len() {
        assert!(TsConnectEvent::decode(&[0u8; 51]).is_none());
        assert!(TsConnectEvent::decode(&[0u8; 52]).is_some());
        assert!(TsVerdict::decode(&[0u8; 15]).is_none());
        assert!(TsStats::decode(&[0u8; 47]).is_none());
    }

    #[test]
    fn verdict_encodes_action_and_remember_flag() {
        let block = TsVerdict::new(9, true, true);
        assert_eq!(block.action, ACTION_BLOCK);
        assert_eq!(block.flags, VERDICT_FLAG_REMEMBER);
        assert_eq!(TsVerdict::decode(&block.encode()), Some(block));

        let permit = TsVerdict::new(9, false, false);
        assert_eq!(permit.action, ACTION_PERMIT);
        assert_eq!(permit.flags, 0);
    }

    #[test]
    fn ip_list_encodes_fixed_stride_and_maps_v4_into_low_bytes() {
        let ips = vec![
            "10.0.0.1".parse::<IpAddr>().unwrap(),
            "2001:db8::1".parse::<IpAddr>().unwrap(),
        ];
        let buf = encode_ip_list(&ips);
        assert_eq!(buf.len(), 2 * TsIp::SIZE);
        // First element: family 4, addr low bytes 10.0.0.1, pad zeroed.
        assert_eq!(buf[0], 4);
        assert_eq!(&buf[1..4], &[0, 0, 0]);
        assert_eq!(&buf[4..8], &[10, 0, 0, 1]);
        // Second element starts at stride 20: family 6.
        assert_eq!(buf[TsIp::SIZE], 6);
    }

    #[test]
    fn mode_wire_roundtrips_and_defaults_to_observe() {
        for m in [KernelMode::Observe, KernelMode::Enforce, KernelMode::Bypass] {
            assert_eq!(KernelMode::from_wire(m.to_wire()), m);
        }
        // Unknown wire value degrades to the safe/stealthy default.
        assert_eq!(KernelMode::from_wire(99), KernelMode::Observe);
        let enc = encode_mode(KernelMode::Enforce, 4000);
        assert_eq!(u32::from_le_bytes(enc[0..4].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(enc[4..8].try_into().unwrap()), 4000);
    }

    #[test]
    fn mode_config_names_roundtrip_and_typos_are_safe() {
        for m in [KernelMode::Observe, KernelMode::Enforce, KernelMode::Bypass] {
            assert_eq!(KernelMode::from_config_name(m.config_name()), m);
        }
        // Case-insensitive + whitespace-tolerant.
        assert_eq!(KernelMode::from_config_name("  ENFORCE "), KernelMode::Enforce);
        // A typo NEVER silently arms enforcement — it falls back to stealth.
        assert_eq!(KernelMode::from_config_name("enfrce"), KernelMode::Observe);
        assert_eq!(KernelMode::from_config_name(""), KernelMode::Observe);
    }

    #[test]
    fn stats_roundtrip() {
        let s = TsStats { classified: 100, blocked: 7, permitted: 93, pended: 4, timed_out: 1, dropped: 0 };
        assert_eq!(TsStats::decode(&s.encode()), Some(s));
    }
}
