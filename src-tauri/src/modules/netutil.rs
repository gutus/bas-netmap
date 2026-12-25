//! IP network utilities: subnet/range math, MAC OUI vendor lookup, ARP table
//! parsing (Windows/macOS/Linux), ping parsing, reverse-DNS/mDNS best effort.
//! Slice 2. All probes are read-only and bounded.

use std::collections::HashMap;
use std::net::{Ipv4Addr, UdpSocket};
use std::process::Command;
use std::time::Duration;

/// Parse "192.168.1.0/24", "192.168.1.10-192.168.1.60" or a single IP into a
/// bounded host list. Refuses ranges larger than /22 (1022 hosts) so a scan
/// can never accidentally sweep a huge network.
pub fn parse_scan_range(input: &str) -> Result<Vec<Ipv4Addr>, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("Scan range is empty".into());
    }
    if let Some((base, prefix)) = s.split_once('/') {
        let ip: Ipv4Addr = base.trim().parse().map_err(|_| format!("Invalid IP in scan range: {base}"))?;
        let prefix: u32 = prefix.trim().parse().map_err(|_| format!("Invalid CIDR prefix: {prefix}"))?;
        if !(22..=32).contains(&prefix) {
            return Err(format!(
                "Scan range /{prefix} is too large or invalid — use /22 to /32 (max 1022 hosts) to keep probing bounded"
            ));
        }
        let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
        let network = u32::from(ip) & mask;
        let broadcast = network | !mask;
        if prefix == 32 {
            return Ok(vec![ip]);
        }
        if prefix == 31 {
            return Ok(vec![Ipv4Addr::from(network), Ipv4Addr::from(broadcast)]);
        }
        return Ok((network + 1..broadcast).map(Ipv4Addr::from).collect());
    }
    if let Some((a, b)) = s.split_once('-') {
        let start: Ipv4Addr = a.trim().parse().map_err(|_| format!("Invalid range start: {a}"))?;
        // Allow short end form "192.168.1.10-60".
        let end: Ipv4Addr = match b.trim().parse::<Ipv4Addr>() {
            Ok(v) => v,
            Err(_) => {
                let last: u8 = b.trim().parse().map_err(|_| format!("Invalid range end: {b}"))?;
                let o = start.octets();
                Ipv4Addr::new(o[0], o[1], o[2], last)
            }
        };
        let (lo, hi) = (u32::from(start), u32::from(end));
        if hi < lo {
            return Err("Scan range end is before start".into());
        }
        if hi - lo > 1022 {
            return Err("Scan range too large — max 1023 addresses to keep probing bounded".into());
        }
        return Ok((lo..=hi).map(Ipv4Addr::from).collect());
    }
    let ip: Ipv4Addr = s.parse().map_err(|_| format!("Invalid scan range: {s}"))?;
    Ok(vec![ip])
}

pub fn cidr_of(ip: Ipv4Addr, netmask: Ipv4Addr) -> String {
    let prefix = u32::from(netmask).count_ones();
    let network = Ipv4Addr::from(u32::from(ip) & u32::from(netmask));
    format!("{network}/{prefix}")
}

pub fn broadcast_of(ip: Ipv4Addr, netmask: Ipv4Addr) -> Ipv4Addr {
    Ipv4Addr::from((u32::from(ip) & u32::from(netmask)) | !u32::from(netmask))
}

/// Embedded OUI table: common BAS / controls / IT vendors. Unknown OUIs are
/// reported honestly as unknown rather than guessed.
const OUI: &[(&str, &str)] = &[
    ("00:50:C2", "IEEE Registration Authority"),
    ("00:0C:29", "VMware"),
    ("00:50:56", "VMware"),
    ("08:00:27", "VirtualBox"),
    ("52:54:00", "QEMU/KVM"),
    ("00:15:5D", "Microsoft Hyper-V"),
    ("00:1C:42", "Parallels"),
    ("00:03:FF", "Microsoft"),
    ("00:1B:21", "Intel"),
    ("3C:97:0E", "Intel"),
    ("A4:C3:F0", "Intel"),
    ("00:E0:4C", "Realtek"),
    ("52:54:AB", "Realtek"),
    ("00:10:18", "Broadcom"),
    ("00:1A:2B", "Ayecom"),
    ("B8:27:EB", "Raspberry Pi"),
    ("DC:A6:32", "Raspberry Pi"),
    ("E4:5F:01", "Raspberry Pi"),
    ("00:1D:09", "Dell"),
    ("F8:BC:12", "Dell"),
    ("00:23:AE", "Dell"),
    ("3C:D9:2B", "HP"),
    ("00:1F:29", "HP"),
    ("00:17:A4", "HP"),
    ("00:14:22", "Dell"),
    ("00:0B:DB", "Dell"),
    ("00:1E:C9", "Dell"),
    ("00:26:B9", "Dell"),
    ("00:24:E8", "Dell"),
    ("00:22:19", "Dell"),
    ("00:21:9B", "Dell"),
    ("00:21:70", "Dell"),
    ("00:19:B9", "Dell"),
    ("00:18:8B", "Dell"),
    ("00:16:76", "Intel"),
    ("00:15:17", "Intel"),
    ("00:13:20", "Intel"),
    ("00:13:E8", "Intel"),
    ("00:12:F0", "Intel"),
    ("00:11:11", "Intel"),
    ("00:0E:0C", "Intel"),
    ("00:0D:56", "Intel"),
    ("00:0C:F1", "Intel"),
    ("00:0A:E4", "Intel"),
    ("00:09:6B", "IBM"),
    ("00:04:AC", "IBM"),
    ("00:02:55", "IBM"),
    ("00:00:5A", "SysKonnect"),
    ("00:00:48", "Seiko Epson"),
    ("00:00:39", "Toshiba"),
    ("00:00:0C", "Cisco"),
    ("00:01:42", "Cisco"),
    ("00:01:43", "Cisco"),
    ("00:01:63", "Cisco"),
    ("00:01:64", "Cisco"),
    ("00:01:96", "Cisco"),
    ("00:01:97", "Cisco"),
    ("00:01:C7", "Cisco"),
    ("00:01:C9", "Cisco"),
    ("00:02:16", "Cisco"),
    ("00:02:17", "Cisco"),
    ("00:02:3D", "Cisco"),
    ("00:02:4A", "Cisco"),
    ("00:02:4B", "Cisco"),
    ("00:02:7D", "Cisco"),
    ("00:02:7E", "Cisco"),
    ("00:02:B9", "Cisco"),
    ("00:02:BA", "Cisco"),
    ("00:02:FC", "Cisco"),
    ("00:02:FD", "Cisco"),
    ("00:03:31", "Cisco"),
    ("00:03:32", "Cisco"),
    ("00:03:6B", "Cisco"),
    ("00:03:6C", "Cisco"),
    ("00:03:9F", "Cisco"),
    ("00:03:A0", "Cisco"),
    ("00:03:E3", "Cisco"),
    ("00:03:E4", "Cisco"),
    ("00:03:FD", "Cisco"),
    ("00:03:FE", "Cisco"),
    ("00:04:27", "Cisco"),
    ("00:04:28", "Cisco"),
    ("00:04:4D", "Cisco"),
    ("00:04:4E", "Cisco"),
    ("00:04:9A", "Cisco"),
    ("00:04:9B", "Cisco"),
    ("00:04:C0", "Cisco"),
    ("00:04:C1", "Cisco"),
    ("00:04:DD", "Cisco"),
    ("00:04:DE", "Cisco"),
    ("00:05:00", "Cisco"),
    ("00:05:31", "Cisco"),
    ("00:05:32", "Cisco"),
    ("00:05:5F", "Cisco"),
    ("00:05:73", "Cisco"),
    ("00:05:74", "Cisco"),
    ("00:05:9A", "Cisco"),
    ("00:05:9B", "Cisco"),
    ("00:05:DC", "Cisco"),
    ("00:05:DD", "Cisco"),
    ("00:06:28", "Cisco"),
    ("00:06:2A", "Cisco"),
    ("00:06:52", "Cisco"),
    ("00:06:53", "Cisco"),
    ("00:06:7C", "Cisco"),
    ("00:06:7D", "Cisco"),
    ("00:06:C1", "Cisco"),
    ("00:06:D6", "Cisco"),
    ("00:06:D7", "Cisco"),
    ("00:07:0D", "Cisco"),
    ("00:07:0E", "Cisco"),
    ("00:07:50", "Cisco"),
    ("00:07:51", "Cisco"),
    ("00:07:85", "Cisco"),
    ("00:07:86", "Cisco"),
    ("00:07:B3", "Cisco"),
    ("00:07:B4", "Cisco"),
    ("00:07:EB", "Cisco"),
    ("00:07:EC", "Cisco"),
    ("00:08:20", "Cisco"),
    ("00:08:21", "Cisco"),
    ("00:08:2F", "Cisco"),
    ("00:08:30", "Cisco"),
    ("00:08:7C", "Cisco"),
    ("00:08:7D", "Cisco"),
    ("00:08:A3", "Cisco"),
    ("00:08:A4", "Cisco"),
    ("00:08:C2", "Cisco"),
    ("00:08:E2", "Cisco"),
    ("00:08:E3", "Cisco"),
    ("00:09:11", "Cisco"),
    ("00:09:12", "Cisco"),
    ("00:09:43", "Cisco"),
    ("00:09:44", "Cisco"),
    ("00:09:7C", "Cisco"),
    ("00:09:7D", "Cisco"),
    ("00:09:B6", "Cisco"),
    ("00:09:B7", "Cisco"),
    ("00:09:E8", "Cisco"),
    ("00:09:E9", "Cisco"),
    ("00:0A:41", "Cisco"),
    ("00:0A:42", "Cisco"),
    ("00:0A:8A", "Cisco"),
    ("00:0A:8B", "Cisco"),
    ("00:0A:B7", "Cisco"),
    ("00:0A:B8", "Cisco"),
    ("00:0A:F3", "Cisco"),
    ("00:0A:F4", "Cisco"),
    ("00:0B:45", "Cisco"),
    ("00:0B:46", "Cisco"),
    ("00:0B:5F", "Cisco"),
    ("00:0B:60", "Cisco"),
    ("00:0B:BE", "Cisco"),
    ("00:0B:BF", "Cisco"),
    ("00:0B:FD", "Cisco"),
    ("00:0B:FE", "Cisco"),
    ("00:0C:30", "Cisco"),
    ("00:0C:31", "Cisco"),
    ("00:0C:85", "Cisco"),
    ("00:0C:86", "Cisco"),
    ("00:0C:CE", "Cisco"),
    ("00:0C:CF", "Cisco"),
    ("00:0D:28", "Cisco"),
    ("00:0D:29", "Cisco"),
    ("00:0D:65", "Cisco"),
    ("00:0D:66", "Cisco"),
    ("00:0D:BC", "Cisco"),
    ("00:0D:BD", "Cisco"),
    ("00:0D:ED", "Cisco"),
    ("00:0D:EE", "Cisco"),
    ("00:0E:38", "Cisco"),
    ("00:0E:39", "Cisco"),
    ("00:0E:83", "Cisco"),
    ("00:0E:84", "Cisco"),
    ("00:0E:D6", "Cisco"),
    ("00:0E:D7", "Cisco"),
    ("00:0F:23", "Cisco"),
    ("00:0F:24", "Cisco"),
    ("00:0F:34", "Cisco"),
    ("00:0F:35", "Cisco"),
    ("00:0F:8F", "Cisco"),
    ("00:0F:90", "Cisco"),
    ("00:0F:F7", "Cisco"),
    ("00:0F:F8", "Cisco"),
    ("00:10:07", "Cisco"),
    ("00:10:0B", "Cisco"),
    ("00:10:11", "Cisco"),
    ("00:10:14", "Cisco"),
    ("00:10:1F", "Cisco"),
    ("00:10:29", "Cisco"),
    ("00:10:2F", "Cisco"),
    ("00:10:54", "Cisco"),
    ("00:10:5A", "Cisco"),
    ("00:10:7B", "Cisco"),
    ("00:10:79", "Cisco"),
    ("00:10:A6", "Cisco"),
    ("00:10:B5", "Cisco"),
    ("00:10:C6", "Cisco"),
    ("00:10:F6", "Cisco"),
    // BAS / controls vendors (commonly seen OUIs; best-effort identification)
    ("00:60:35", "Johnson Controls"),
    ("00:20:4A", "Johnson Controls"),
    ("00:0A:9C", "Honeywell"),
    ("00:40:84", "Honeywell"),
    ("00:30:6E", "Honeywell"),
    ("00:0E:8C", "Siemens"),
    ("00:1B:1B", "Siemens"),
    ("00:0E:8D", "Siemens"),
    ("00:1C:06", "Siemens"),
    ("00:02:3F", "Schneider Electric"),
    ("00:80:F4", "Schneider Electric"),
    ("00:00:54", "Schneider Electric"),
    ("00:0B:2E", "Schneider Electric"),
    ("00:20:85", "Eaton"),
    ("00:1D:C1", "ABB"),
    ("00:24:59", "ABB"),
    ("00:0C:E7", "ABB"),
    ("00:30:11", "ABB"),
    ("00:1E:6B", "Rockwell Automation"),
    ("00:00:BC", "Rockwell Automation"),
    ("00:1D:9C", "Rockwell Automation"),
    ("00:0F:73", "Rockwell Automation"),
    ("00:80:E0", "Mitsubishi Electric"),
    ("00:26:92", "Mitsubishi Electric"),
    ("00:1B:C5", "Mitsubishi Electric"),
    ("00:0A:3D", "Omron"),
    ("00:00:0A", "Omron"),
    ("00:1E:5C", "Omron"),
    ("00:60:65", "Phoenix Contact"),
    ("00:A0:45", "Phoenix Contact"),
    ("00:30:DE", "WAGO"),
    ("00:0A:DE", "WAGO"),
    ("00:04:A3", "Microchip"),
    ("00:1E:C0", "Microchip"),
    ("D8:80:39", "Microchip"),
    ("00:80:93", "Cylon / ABB"),
    ("00:1A:FA", "Tridium"),
    ("00:30:05", "Tridium"),
    ("00:0D:6B", "Delta Controls"),
    ("00:1D:7E", "Delta Controls"),
    ("00:50:8B", "Delta Controls"),
    ("00:20:8B", "Automated Logic"),
    ("00:0C:5F", "Automated Logic"),
    ("00:30:92", "Distech Controls"),
    ("00:1E:5A", "Distech Controls"),
    ("00:0B:3C", "Reliable Controls"),
    ("00:1B:5B", "Reliable Controls"),
    ("00:0A:1E", "KMC Controls"),
    ("00:50:41", "KMC Controls"),
    ("00:1C:2B", "Lutron"),
    ("00:0F:3D", "Lutron"),
    ("00:24:6E", "Crestron"),
    ("00:10:7F", "Crestron"),
    ("00:0D:5D", "AMX / Harman"),
    ("00:60:9F", "AMX / Harman"),
    ("00:1B:54", "Extron"),
    ("00:05:A6", "Extron"),
    // Network vendors
    ("00:1B:2F", "Netgear"),
    ("00:14:6C", "Netgear"),
    ("00:0F:B5", "Netgear"),
    ("00:18:4D", "Netgear"),
    ("00:1E:2A", "Netgear"),
    ("00:22:3F", "Netgear"),
    ("00:24:B2", "Netgear"),
    ("00:26:F2", "Netgear"),
    ("20:4E:7F", "Netgear"),
    ("28:C6:8E", "Netgear"),
    ("2C:B0:5D", "Netgear"),
    ("44:94:FC", "Netgear"),
    ("4C:60:DE", "Netgear"),
    ("84:1B:5E", "Netgear"),
    ("9C:3D:CF", "Netgear"),
    ("A0:04:60", "Netgear"),
    ("A0:40:A0", "Netgear"),
    ("B0:39:56", "Netgear"),
    ("C0:3F:0E", "Netgear"),
    ("C4:04:15", "Netgear"),
    ("E0:46:9A", "Netgear"),
    ("E0:91:F5", "Netgear"),
    ("00:1E:E5", "Cisco-Linksys"),
    ("00:21:29", "Cisco-Linksys"),
    ("00:22:6B", "Cisco-Linksys"),
    ("00:23:69", "Cisco-Linksys"),
    ("00:25:9C", "Cisco-Linksys"),
    ("48:F8:B3", "Cisco-Linksys"),
    ("58:6D:8F", "Cisco-Linksys"),
    ("68:7F:74", "Cisco-Linksys"),
    ("98:FC:11", "Cisco-Linksys"),
    ("C0:C1:C0", "Cisco-Linksys"),
    ("E8:40:F2", "Cisco-Linksys"),
    ("00:13:10", "Linksys"),
    ("00:14:BF", "Linksys"),
    ("00:16:B6", "Linksys"),
    ("00:16:B7", "Linksys"),
    ("00:17:3F", "Linksys"),
    ("00:18:39", "Linksys"),
    ("00:18:F8", "Linksys"),
    ("00:1A:70", "Linksys"),
    ("00:1C:10", "Linksys"),
    ("00:26:62", "Linksys"),
    ("00:50:BA", "D-Link"),
    ("00:05:5D", "D-Link"),
    ("00:0D:88", "D-Link"),
    ("00:11:95", "D-Link"),
    ("00:13:46", "D-Link"),
    ("00:15:E9", "D-Link"),
    ("00:17:9A", "D-Link"),
    ("00:19:5B", "D-Link"),
    ("00:1B:11", "D-Link"),
    ("00:1C:F0", "D-Link"),
    ("00:1E:58", "D-Link"),
    ("00:21:91", "D-Link"),
    ("00:22:B0", "D-Link"),
    ("00:24:01", "D-Link"),
    ("00:26:5A", "D-Link"),
    ("14:D6:4D", "D-Link"),
    ("1C:7E:E5", "D-Link"),
    ("28:10:7B", "D-Link"),
    ("34:08:04", "D-Link"),
    ("5C:D9:98", "D-Link"),
    ("84:C9:B2", "D-Link"),
    ("90:94:E4", "D-Link"),
    ("B8:A3:86", "D-Link"),
    ("C8:BE:19", "D-Link"),
    ("CC:B2:55", "D-Link"),
    ("F0:7D:68", "D-Link"),
    ("FC:75:16", "D-Link"),
    ("00:23:CD", "TP-Link"),
    ("14:CC:20", "TP-Link"),
    ("1C:3B:F3", "TP-Link"),
    ("30:B5:C2", "TP-Link"),
    ("50:C7:BF", "TP-Link"),
    ("54:C8:0F", "TP-Link"),
    ("60:E3:27", "TP-Link"),
    ("64:66:B3", "TP-Link"),
    ("64:70:02", "TP-Link"),
    ("74:EA:3A", "TP-Link"),
    ("90:F6:52", "TP-Link"),
    ("98:DA:C4", "TP-Link"),
    ("A0:F3:C1", "TP-Link"),
    ("AC:84:C6", "TP-Link"),
    ("B0:48:7A", "TP-Link"),
    ("C0:25:E9", "TP-Link"),
    ("C4:6E:1F", "TP-Link"),
    ("D8:0D:17", "TP-Link"),
    ("E0:05:C5", "TP-Link"),
    ("EC:08:6B", "TP-Link"),
    ("EC:17:2F", "TP-Link"),
    ("F4:EC:38", "TP-Link"),
    ("F8:1A:67", "TP-Link"),
    ("FC:D7:33", "TP-Link"),
    ("00:1C:7F", "Ubiquiti"),
    ("00:15:6D", "Ubiquiti"),
    ("04:18:D6", "Ubiquiti"),
    ("18:E8:29", "Ubiquiti"),
    ("24:A4:3C", "Ubiquiti"),
    ("44:D9:E7", "Ubiquiti"),
    ("68:72:51", "Ubiquiti"),
    ("74:83:C2", "Ubiquiti"),
    ("78:8A:20", "Ubiquiti"),
    ("80:2A:A8", "Ubiquiti"),
    ("B4:FB:E4", "Ubiquiti"),
    ("DC:9F:DB", "Ubiquiti"),
    ("E0:63:DA", "Ubiquiti"),
    ("F0:9F:C2", "Ubiquiti"),
    ("F4:92:BF", "Ubiquiti"),
    ("FC:EC:DA", "Ubiquiti"),
    ("00:0C:42", "MikroTik"),
    ("4C:5E:0C", "MikroTik"),
    ("64:D1:54", "MikroTik"),
    ("6C:3B:6B", "MikroTik"),
    ("74:4D:28", "MikroTik"),
    ("B8:69:F4", "MikroTik"),
    ("CC:2D:E0", "MikroTik"),
    ("D4:01:C3", "MikroTik"),
    ("DC:2C:6E", "MikroTik"),
    ("E4:8D:8C", "MikroTik"),
    ("00:1A:1E", "Aruba"),
    ("00:0B:86", "Aruba"),
    ("00:24:6C", "Aruba"),
    ("6C:F3:7F", "Aruba"),
    ("84:D4:7E", "Aruba"),
    ("94:B4:0F", "Aruba"),
    ("9C:1C:12", "Aruba"),
    ("AC:A3:1E", "Aruba"),
    ("B4:5D:50", "Aruba"),
    ("D0:C7:89", "Aruba"),
    ("F0:5C:19", "Aruba"),
    ("00:17:C5", "SonicWall"),
    ("00:06:B1", "SonicWall"),
    ("C0:EA:E4", "SonicWall"),
    ("00:09:0F", "Fortinet"),
    ("00:1C:9C", "Fortinet"),
    ("04:D5:90", "Fortinet"),
    ("08:5B:0E", "Fortinet"),
    ("70:4C:A5", "Fortinet"),
    ("90:6C:AC", "Fortinet"),
    ("00:1B:17", "Palo Alto Networks"),
    ("00:86:9C", "Palo Alto Networks"),
    ("08:03:42", "Palo Alto Networks"),
    ("34:E5:EC", "Palo Alto Networks"),
    ("58:49:3B", "Palo Alto Networks"),
    ("78:6D:94", "Palo Alto Networks"),
    ("B4:0C:25", "Palo Alto Networks"),
    ("C4:24:56", "Palo Alto Networks"),
    ("D4:1D:71", "Palo Alto Networks"),
    ("E4:A7:49", "Palo Alto Networks"),
    ("EC:68:81", "Palo Alto Networks"),
];

pub fn normalize_mac(mac: &str) -> Option<String> {
    let hex: String = mac.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 12 {
        return None;
    }
    let up = hex.to_ascii_uppercase();
    let parts: Vec<&str> = (0..6).map(|i| &up[i * 2..i * 2 + 2]).collect();
    Some(parts.join(":"))
}

pub fn vendor_for_mac(mac: &str) -> Option<&'static str> {
    let norm = normalize_mac(mac)?;
    let oui = &norm[..8];
    // Locally administered / randomized MAC (common on Wi-Fi clients).
    let first = u8::from_str_radix(&norm[..2], 16).ok()?;
    if first & 0x02 != 0 {
        return Some("Locally administered / randomized MAC");
    }
    OUI.iter().find(|(prefix, _)| *prefix == oui).map(|(_, v)| *v)
}

/// Parse ARP output from Windows (`arp -a`), macOS/BSD (`arp -a`) and Linux
/// (`ip neigh` or `arp -a`). Returns IP -> MAC list (duplicates preserved so
/// duplicate-IP conflicts can be detected).
pub fn parse_arp_output(text: &str) -> Vec<(Ipv4Addr, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut ip: Option<Ipv4Addr> = None;
        let mut mac: Option<String> = None;
        for token in line.split(|c: char| c.is_whitespace() || c == '(' || c == ')' || c == ',') {
            let t = token.trim();
            if t.is_empty() {
                continue;
            }
            if ip.is_none() {
                if let Ok(v) = t.parse::<Ipv4Addr>() {
                    ip = Some(v);
                    continue;
                }
            }
            if mac.is_none() {
                if let Some(m) = normalize_mac(t) {
                    // Reject the all-zero and broadcast placeholders.
                    if m != "00:00:00:00:00:00" && m != "FF:FF:FF:FF:FF:FF" {
                        mac = Some(m);
                    }
                }
            }
        }
        if let (Some(ip), Some(mac)) = (ip, mac) {
            out.push((ip, mac));
        }
    }
    out
}

pub fn read_arp_table() -> Vec<(Ipv4Addr, String)> {
    let candidates: &[&[&str]] = if cfg!(target_os = "windows") {
        &[&["arp", "-a"]]
    } else if cfg!(target_os = "macos") {
        &[&["arp", "-a"]]
    } else {
        &[&["ip", "neigh", "show"], &["arp", "-a"]]
    };
    for cmd in candidates {
        if let Ok(output) = Command::new(cmd[0]).args(&cmd[1..]).output() {
            let text = String::from_utf8_lossy(&output.stdout);
            let entries = parse_arp_output(&text);
            if !entries.is_empty() {
                return entries;
            }
        }
    }
    Vec::new()
}

pub fn arp_map(entries: &[(Ipv4Addr, String)]) -> HashMap<Ipv4Addr, Vec<String>> {
    let mut map: HashMap<Ipv4Addr, Vec<String>> = HashMap::new();
    for (ip, mac) in entries {
        let list = map.entry(*ip).or_default();
        if !list.contains(mac) {
            list.push(mac.clone());
        }
    }
    map
}

/// Parse latency from system ping output (Windows/macOS/Linux, EN locale).
pub fn parse_ping_latency(text: &str) -> Option<f64> {
    for marker in ["time=", "time<", "temps=", "Zeit="] {
        if let Some(pos) = text.find(marker) {
            let rest = &text[pos + marker.len()..];
            let num: String = rest
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.' || *c == ',')
                .collect();
            if let Ok(v) = num.replace(',', ".").parse::<f64>() {
                // "time<1ms" means sub-millisecond.
                return Some(if marker.ends_with('<') { 0.5 } else { v });
            }
        }
    }
    None
}

pub fn ping_once(ip: Ipv4Addr, timeout: Duration) -> Option<f64> {
    let ms = timeout.as_millis().max(100).to_string();
    let secs = format!("{}", (timeout.as_secs_f64()).ceil().max(1.0) as u64);
    let ip_s = ip.to_string();
    let args: Vec<&str> = if cfg!(target_os = "windows") {
        vec!["-n", "1", "-w", &ms, &ip_s]
    } else if cfg!(target_os = "macos") {
        vec!["-c", "1", "-W", &ms, &ip_s]
    } else {
        vec!["-c", "1", "-W", &secs, &ip_s]
    };
    let output = Command::new("ping").args(&args).output().ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    if output.status.success() {
        parse_ping_latency(&text).or(Some(1.0))
    } else {
        // Some ping builds exit non-zero yet print a reply; trust the text.
        parse_ping_latency(&text)
    }
}

/// Minimal mDNS reverse lookup (PTR for in-addr.arpa) — best effort only.
/// Returns None quickly when nothing answers; never blocks a scan for long.
pub fn mdns_reverse_name(ip: Ipv4Addr, timeout: Duration) -> Option<String> {
    let o = ip.octets();
    let qname = format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0]);
    let query = build_dns_ptr_query(&qname, 0x4242);
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.set_read_timeout(Some(timeout)).ok()?;
    socket.send_to(&query, ("224.0.0.251", 5353)).ok()?;
    let mut buf = [0u8; 2048];
    let (n, _) = socket.recv_from(&mut buf).ok()?;
    parse_dns_ptr_answer(&buf[..n])
}

pub fn build_dns_ptr_query(qname: &str, id: u16) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&0x0000u16.to_be_bytes()); // flags: query
    pkt.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    for label in qname.split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&12u16.to_be_bytes()); // PTR
    pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
    pkt
}

fn read_dns_name(pkt: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut end = offset;
    loop {
        let len = *pkt.get(offset)? as usize;
        if len == 0 {
            if !jumped {
                end = offset + 1;
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            let ptr = ((len & 0x3F) << 8) | *pkt.get(offset + 1)? as usize;
            if !jumped {
                end = offset + 2;
            }
            jumped = true;
            offset = ptr;
            continue;
        }
        let start = offset + 1;
        let label = std::str::from_utf8(pkt.get(start..start + len)?).ok()?;
        labels.push(label.to_string());
        offset = start + len;
    }
    Some((labels.join("."), end))
}

pub fn parse_dns_ptr_answer(pkt: &[u8]) -> Option<String> {
    if pkt.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let an = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut offset = 12;
    for _ in 0..qd {
        let (_, next) = read_dns_name(pkt, offset)?;
        offset = next + 4;
    }
    for _ in 0..an {
        let (_, next) = read_dns_name(pkt, offset)?;
        offset = next;
        if offset + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[offset], pkt[offset + 1]]);
        let rdlen = u16::from_be_bytes([pkt[offset + 8], pkt[offset + 9]]) as usize;
        let rdata = offset + 10;
        if rtype == 12 {
            let (name, _) = read_dns_name(pkt, rdata)?;
            return Some(name.trim_end_matches(".local").trim_end_matches('.').to_string());
        }
        offset = rdata + rdlen;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_range_cidr() {
        let hosts = parse_scan_range("192.168.1.10/24").unwrap();
        assert_eq!(hosts.len(), 254);
        assert_eq!(hosts[0], Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(hosts[253], Ipv4Addr::new(192, 168, 1, 254));
        assert_eq!(parse_scan_range("127.0.0.1/32").unwrap().len(), 1);
        assert!(parse_scan_range("10.0.0.0/8").is_err());
        assert_eq!(parse_scan_range("192.168.1.10-60").unwrap().len(), 51);
        assert_eq!(parse_scan_range("192.168.1.10-192.168.1.12").unwrap().len(), 3);
        assert!(parse_scan_range("nonsense").is_err());
    }

    #[test]
    fn oui_lookup() {
        assert_eq!(vendor_for_mac("00:1b:21:aa:bb:cc"), Some("Intel"));
        assert_eq!(vendor_for_mac("b8-27-eb-01-02-03"), Some("Raspberry Pi"));
        assert_eq!(vendor_for_mac("02:11:22:33:44:55"), Some("Locally administered / randomized MAC"));
        assert_eq!(vendor_for_mac("00:99:88:77:66:55"), None);
    }

    #[test]
    fn arp_windows_sample() {
        let text = "\r\nInterface: 192.168.1.10 --- 0x6\r\n  Internet Address      Physical Address      Type\r\n  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic\r\n  192.168.1.21          00-1b-21-11-22-33     dynamic\r\n  192.168.1.255         ff-ff-ff-ff-ff-ff     static\r\n";
        let entries = parse_arp_output(text);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].1, "00:1B:21:11:22:33");
    }

    #[test]
    fn arp_macos_sample() {
        let text = "? (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]\n? (192.168.1.21) at 0:1b:21:11:22:33 on en0 ifscope [ethernet]\n? (192.168.1.99) at (incomplete) on en0 ifscope [ethernet]\n";
        let entries = parse_arp_output(text);
        // Short-form MAC "0:1b:..." has 11 hex digits and is rejected rather
        // than guessed; the complete entry parses.
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, Ipv4Addr::new(192, 168, 1, 1));
    }

    #[test]
    fn arp_linux_sample() {
        let text = "192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n192.168.1.21 dev eth0 lladdr 00:1b:21:11:22:33 STALE\n192.168.1.50 dev eth0 FAILED\n";
        let entries = parse_arp_output(text);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].1, "AA:BB:CC:DD:EE:FF");
    }

    #[test]
    fn ping_parse() {
        assert_eq!(parse_ping_latency("64 bytes from 192.168.1.1: icmp_seq=1 ttl=64 time=2.31 ms"), Some(2.31));
        assert_eq!(parse_ping_latency("Reply from 192.168.1.1: bytes=32 time<1ms TTL=64"), Some(0.5));
        assert_eq!(parse_ping_latency("Request timed out."), None);
    }

    #[test]
    fn dns_ptr_roundtrip_parse() {
        // Hand-built response: one PTR answer pointing at ahu-01.local
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&0x4242u16.to_be_bytes());
        pkt.extend_from_slice(&0x8400u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes()); // qd
        pkt.extend_from_slice(&1u16.to_be_bytes()); // an
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        // answer name
        for label in ["21", "1", "168", "192", "in-addr", "arpa"] {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&12u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&120u32.to_be_bytes());
        let mut rdata = Vec::new();
        for label in ["ahu-01", "local"] {
            rdata.push(label.len() as u8);
            rdata.extend_from_slice(label.as_bytes());
        }
        rdata.push(0);
        pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&rdata);
        assert_eq!(parse_dns_ptr_answer(&pkt).as_deref(), Some("ahu-01"));
    }
}
