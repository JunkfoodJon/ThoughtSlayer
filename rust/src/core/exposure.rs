//! EXPOSURE — what on this machine other devices could reach
//! (INTELLIGENCE_BATCH2 G1, the part that moves listeners out of sight).
//!
//! A connection is a conversation; an open port is a *door*. MONITOR is about
//! conversations, so the doors used to be either missing (TCP LISTEN sockets
//! were dropped by the sniffer) or mixed in as dozens of "(listening)" rows.
//! This module answers the question a person actually has about them: *what
//! is open, how far does it reach, and what is it for?*
//!
//! - `reach_of` classifies the address a door is bound to: every network,
//!   this network only, the local link, this computer only — or, rarely, a
//!   public address directly on the internet.
//! - `port_info` names well-known doors in plain words, and marks the ones
//!   that let another computer control or read this one.
//!
//! Pure and local. Whether Windows Firewall actually lets anyone through is a
//! separate decision (per program and network type) this does not claim to
//! know — the view says so.

use std::net::IpAddr;

/// How far an open port reaches, widest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reach {
    /// Bound to a public address: directly on the internet.
    Internet,
    /// Bound to every interface (0.0.0.0 / ::): any network this PC joins.
    Everywhere,
    /// Bound to a private LAN address: devices on that network.
    Network,
    /// Link-local (169.254.x / fe80::): the same cable or Wi-Fi segment.
    Link,
    /// Loopback: nothing outside this computer.
    ThisComputer,
}

impl Reach {
    pub fn label(self) -> &'static str {
        match self {
            Reach::Internet     => "PUBLIC IP",
            Reach::Everywhere   => "ALL NETWORKS",
            Reach::Network      => "THIS NETWORK",
            Reach::Link         => "LINK-LOCAL",
            Reach::ThisComputer => "THIS PC ONLY",
        }
    }

    /// One plain sentence.
    pub fn plain(self) -> &'static str {
        match self {
            Reach::Internet     => "Bound to a public address \u{2014} reachable from the internet if the firewall allows it.",
            Reach::Everywhere   => "Open on every network this PC joins \u{2014} home, work, caf\u{e9} Wi-Fi \u{2014} if the firewall allows it.",
            Reach::Network      => "Open to devices on one local network, if the firewall allows it.",
            Reach::Link         => "Open only to devices on the same cable or Wi-Fi segment.",
            Reach::ThisComputer => "Only programs on this computer can reach it.",
        }
    }

    /// Anything outside this computer can knock.
    pub fn open_to_others(self) -> bool { self != Reach::ThisComputer }
}

/// Classify the local address a port is bound to. Unparseable input counts as
/// `Everywhere` — never under-report a door.
pub fn reach_of(addr: &str) -> Reach {
    let a = addr.trim().trim_start_matches('[').trim_end_matches(']');
    let a = a.split('%').next().unwrap_or(a); // fe80::1%12 zone id
    let Ok(ip) = a.parse::<IpAddr>() else { return Reach::Everywhere };
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    if ip.is_unspecified() { return Reach::Everywhere; }
    if ip.is_loopback() { return Reach::ThisComputer; }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if v4.is_link_local() { Reach::Link }
            else if v4.is_private() || (o[0] == 100 && (64..128).contains(&o[1])) { Reach::Network } // + CGNAT
            else { Reach::Internet }
        }
        IpAddr::V6(v6) => {
            let s = v6.segments()[0];
            if s & 0xffc0 == 0xfe80 { Reach::Link }
            else if s & 0xfe00 == 0xfc00 { Reach::Network } // unique local
            else { Reach::Internet }
        }
    }
}

/// What a well-known door is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortInfo {
    pub name: &'static str,
    /// Lets another computer control this one, log in, or read its files.
    pub remote_control: bool,
}

const fn pi(name: &'static str, remote_control: bool) -> Option<PortInfo> {
    Some(PortInfo { name, remote_control })
}

/// Plain name for a well-known port (local table — no lookups).
pub fn port_info(tcp: bool, port: u16) -> Option<PortInfo> {
    if tcp {
        match port {
            21 => pi("file transfer (FTP)", true),
            22 => pi("remote login (SSH)", true),
            23 => pi("remote login, unencrypted (Telnet)", true),
            25 => pi("mail server (SMTP)", false),
            53 => pi("name lookups (DNS server)", false),
            80 | 8080 | 8000 | 8008 => pi("web server", false),
            135 => pi("Windows remote procedure calls (RPC)", false),
            139 => pi("old-style file sharing (NetBIOS)", true),
            443 | 8443 => pi("secure web server", false),
            445 => pi("file & printer sharing (SMB)", true),
            1433 => pi("SQL Server database", false),
            2869 => pi("device discovery events (UPnP)", false),
            3306 => pi("MySQL database", false),
            3389 => pi("Remote Desktop", true),
            5040 => pi("Connected Devices Platform", false),
            5357 | 5358 => pi("network device discovery (WSD)", false),
            5432 => pi("PostgreSQL database", false),
            5900..=5903 => pi("remote screen control (VNC)", true),
            5985 | 5986 => pi("PowerShell remoting (WinRM)", true),
            7680 => pi("Windows Update sharing (Delivery Optimization)", false),
            9100 => pi("printer", false),
            11434 => pi("local AI model server (Ollama)", false),
            27036 | 27037 => pi("Steam in-home streaming", false),
            _ => None,
        }
    } else {
        match port {
            53 => pi("name lookups (DNS)", false),
            67 | 68 => pi("network address assignment (DHCP)", false),
            123 => pi("clock sync (NTP)", false),
            137 => pi("old-style name lookups (NetBIOS)", false),
            138 => pi("old-style file sharing messages (NetBIOS)", false),
            500 => pi("VPN / IPsec key exchange", false),
            1900 => pi("device discovery (SSDP / UPnP)", false),
            3702 => pi("network device discovery (WS-Discovery)", false),
            3478..=3481 => pi("voice / video calls (STUN)", false),
            4500 => pi("VPN / IPsec through routers", false),
            5050 => pi("Connected Devices Platform", false),
            5353 => pi("local name discovery (mDNS / Bonjour)", false),
            5355 => pi("local name lookups (LLMNR)", false),
            27036 => pi("Steam in-home streaming", false),
            _ => None,
        }
    }
}

/// Windows hands out client ports from here up; a UDP socket bound in this
/// range is almost always a program's own outgoing traffic (QUIC, calls),
/// not a service waiting for others.
pub const EPHEMERAL_START: u16 = 49152;

/// A UDP endpoint worth listing as a door (a service port, not a client
/// socket from the ephemeral range).
pub fn udp_is_service(port: u16) -> bool {
    port != 0 && (port < EPHEMERAL_START || port_info(false, port).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reach_classifies_bind_addresses() {
        assert_eq!(reach_of("0.0.0.0"), Reach::Everywhere);
        assert_eq!(reach_of("::"), Reach::Everywhere);
        assert_eq!(reach_of("127.0.0.1"), Reach::ThisComputer);
        assert_eq!(reach_of("::1"), Reach::ThisComputer);
        assert_eq!(reach_of("192.168.1.85"), Reach::Network);
        assert_eq!(reach_of("172.20.0.1"), Reach::Network);
        assert_eq!(reach_of("10.0.0.2"), Reach::Network);
        assert_eq!(reach_of("100.100.1.1"), Reach::Network, "CGNAT / Tailscale range");
        assert_eq!(reach_of("fd12::1"), Reach::Network);
        assert_eq!(reach_of("169.254.3.4"), Reach::Link);
        assert_eq!(reach_of("fe80::2205:9e36:d360:ab5b"), Reach::Link);
        assert_eq!(reach_of("fe80::1%12"), Reach::Link);
        assert_eq!(reach_of("::ffff:127.0.0.1"), Reach::ThisComputer);
        assert_eq!(reach_of("8.8.8.8"), Reach::Internet);
        assert_eq!(reach_of("2001:4860::1"), Reach::Internet);
        assert_eq!(reach_of("garbage"), Reach::Everywhere, "never under-report");
        assert!(Reach::Internet < Reach::Everywhere && Reach::Link < Reach::ThisComputer, "widest first");
        assert!(!Reach::ThisComputer.open_to_others());
        assert!(Reach::Link.open_to_others());
    }

    #[test]
    fn well_known_ports_are_named_and_remote_control_flagged() {
        assert!(port_info(true, 3389).unwrap().remote_control);
        assert!(port_info(true, 445).unwrap().remote_control);
        assert!(!port_info(true, 135).unwrap().remote_control);
        assert_eq!(port_info(false, 1900).unwrap().name, "device discovery (SSDP / UPnP)");
        assert!(port_info(true, 1900).is_none(), "TCP and UDP tables are separate");
        assert!(port_info(true, 51234).is_none());
    }

    #[test]
    fn ephemeral_udp_sockets_are_not_doors() {
        assert!(udp_is_service(1900));
        assert!(udp_is_service(5353));
        assert!(!udp_is_service(55119), "a client's QUIC socket");
        assert!(!udp_is_service(0));
    }
}
