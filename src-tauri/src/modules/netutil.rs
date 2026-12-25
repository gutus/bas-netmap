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
    let first = u8::from_str_radix(&norm[..2], 16).ok()?;
    if first & 0x02 != 0 {
        return Some("Locally administered / randomized MAC");
    }
    let b = |i: usize| u8::from_str_radix(&norm[i..i + 2], 16).ok();
    super::oui_data::lookup_mac_octets(b(0)?, b(3)?, b(6)?)
}

#[cfg(test)]
mod oui_tests {
    use super::vendor_for_mac;
    #[test]
    fn oui_lookup_and_randomized() {
        assert_eq!(vendor_for_mac("00:03:93:11:22:33"), Some("Apple, Inc."));
        assert_eq!(vendor_for_mac("EC:1C:5D:11:22:33"), Some("Siemens AG"));
        assert_eq!(vendor_for_mac("02:11:22:33:44:55"), Some("Locally administered / randomized MAC"));
        assert_eq!(vendor_for_mac("00:FF:FF:11:22:33"), None);
    }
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
        assert_eq!(vendor_for_mac("00:1b:21:aa:bb:cc"), Some("Intel Corporate"));
        assert_eq!(vendor_for_mac("b8-27-eb-01-02-03"), Some("Raspberry Pi Foundation"));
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
