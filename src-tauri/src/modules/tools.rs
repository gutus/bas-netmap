//! Troubleshooter tools + switch SNMP/LLDP (read-only): subnet calculator,
//! duplicate-IP finder, free-IP suggestion, rogue-DHCP detection best
//! effort, SNMP v2c Get/GetNext (sysName/sysDescr/ifTable/LLDP-MIB).
//! Honest limits: DHCP replies normally go to UDP 68 (may need admin);
//! SNMP needs the correct read community; LLDP tables vary by vendor.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant};

// ------------------------------------------------------------ subnet calc

#[derive(Debug, Clone, Serialize)]
pub struct SubnetInfo {
    pub cidr: String,
    pub network: String,
    pub broadcast: String,
    pub netmask: String,
    pub wildcard: String,
    pub first_host: String,
    pub last_host: String,
    pub host_count: u64,
    pub is_private: bool,
    pub contains: Option<bool>,
}

pub fn subnet_calc(input: &str, contains_ip: Option<&str>) -> Result<SubnetInfo, String> {
    let s = input.trim();
    let (ip_str, prefix) = if let Some((a, b)) = s.split_once('/') {
        let p: u32 = if b.contains('.') {
            let mask: Ipv4Addr = b.trim().parse().map_err(|_| format!("Invalid netmask: {b}"))?;
            u32::from(mask).count_ones()
        } else {
            b.trim().parse().map_err(|_| format!("Invalid prefix: {b}"))?
        };
        (a.trim().to_string(), p)
    } else {
        (s.to_string(), 24)
    };
    if prefix > 32 {
        return Err("Prefix must be 0-32".into());
    }
    let ip: Ipv4Addr = ip_str.parse().map_err(|_| format!("Invalid IP: {ip_str}"))?;
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
    let network = u32::from(ip) & mask;
    let broadcast = network | !mask;
    let (first, last, hosts) = if prefix >= 31 {
        (network, broadcast, (broadcast - network + 1) as u64)
    } else {
        (network + 1, broadcast - 1, (broadcast - network - 1) as u64)
    };
    let contains = contains_ip.and_then(|c| {
        let addr: Ipv4Addr = c.trim().parse().ok()?;
        Some(u32::from(addr) & mask == network)
    });
    Ok(SubnetInfo {
        cidr: format!("{}/{prefix}", Ipv4Addr::from(network)),
        network: Ipv4Addr::from(network).to_string(),
        broadcast: Ipv4Addr::from(broadcast).to_string(),
        netmask: Ipv4Addr::from(mask).to_string(),
        wildcard: Ipv4Addr::from(!mask).to_string(),
        first_host: Ipv4Addr::from(first).to_string(),
        last_host: Ipv4Addr::from(last).to_string(),
        host_count: hosts,
        is_private: ip.is_private(),
        contains,
    })
}

// ------------------------------------------------- duplicate + free IP

#[derive(Debug, Clone, Deserialize)]
pub struct IpMac {
    pub ip: String,
    pub mac: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DuplicateIp {
    pub ip: String,
    pub macs: Vec<String>,
}

pub fn find_duplicates(entries: &[IpMac]) -> Vec<DuplicateIp> {
    let mut by_ip: HashMap<String, Vec<String>> = HashMap::new();
    for e in entries {
        if let Some(mac) = &e.mac {
            let list = by_ip.entry(e.ip.clone()).or_default();
            let norm = mac.to_ascii_uppercase();
            if !list.contains(&norm) {
                list.push(norm);
            }
        }
    }
    let mut out: Vec<DuplicateIp> = by_ip
        .into_iter()
        .filter(|(_, macs)| macs.len() > 1)
        .map(|(ip, macs)| DuplicateIp { ip, macs })
        .collect();
    out.sort_by(|a, b| a.ip.cmp(&b.ip));
    out
}

/// Suggest free IPs in the subnet: skips used, network, broadcast, and
/// reserved (.1 gateway-style low addresses deprioritised, suggested last).
/// Always verify with a ping/ARP before assigning — suggestion only.
pub fn suggest_free_ips(
    cidr: &str,
    used: &[String],
    reserved: &[String],
    count: usize,
) -> Result<Vec<String>, String> {
    let info = subnet_calc(cidr, None)?;
    let network: u32 = info.network.parse::<Ipv4Addr>().unwrap().into();
    let broadcast: u32 = info.broadcast.parse::<Ipv4Addr>().unwrap().into();
    if broadcast - network > 4096 {
        return Err("Subnet too large for free-IP suggestion — use /20 or smaller".into());
    }
    let used_set: std::collections::HashSet<u32> = used
        .iter()
        .chain(reserved.iter())
        .filter_map(|s| s.trim().parse::<Ipv4Addr>().ok())
        .map(u32::from)
        .collect();
    let mut preferred = Vec::new();
    let mut low = Vec::new();
    for addr in network + 1..broadcast {
        if used_set.contains(&addr) {
            continue;
        }
        if addr - network < 10 {
            low.push(addr);
        } else {
            preferred.push(addr);
        }
        if preferred.len() >= count {
            break;
        }
    }
    preferred.extend(low);
    Ok(preferred
        .into_iter()
        .take(count)
        .map(|a| Ipv4Addr::from(a).to_string())
        .collect())
}

// ------------------------------------------------------------ DHCP rogue

#[derive(Debug, Clone, Serialize)]
pub struct DhcpOffer {
    pub server_ip: String,
    pub offered_ip: String,
    pub router: Option<String>,
    pub dns: Vec<String>,
    pub lease_s: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DhcpResult {
    pub offers: Vec<DhcpOffer>,
    pub rogue_suspected: bool,
    pub note: String,
}

pub fn encode_dhcp_discover(xid: u32, mac: [u8; 6]) -> Vec<u8> {
    let mut p = vec![0u8; 240];
    p[0] = 1; // BOOTREQUEST
    p[1] = 1; // Ethernet
    p[2] = 6; // hlen
    p[4..8].copy_from_slice(&xid.to_be_bytes());
    p[10] = 0x80; // broadcast flag: replies broadcast (visible without port 68 bind)
    p[28..34].copy_from_slice(&mac);
    p[236..240].copy_from_slice(&[99, 130, 83, 99]); // magic cookie
    p.extend_from_slice(&[53, 1, 1]); // option 53 = DHCPDISCOVER
    p.extend_from_slice(&[55, 4, 1, 3, 6, 51]); // parameter request list
    p.push(255);
    p
}

pub fn parse_dhcp_offer(pkt: &[u8]) -> Option<DhcpOffer> {
    if pkt.len() < 240 || pkt[0] != 2 || pkt[236..240] != [99, 130, 83, 99] {
        return None;
    }
    let offered = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]).to_string();
    let mut server = Ipv4Addr::new(pkt[20], pkt[21], pkt[22], pkt[23]).to_string();
    let mut router = None;
    let mut dns = Vec::new();
    let mut lease = None;
    let mut msg_type = None;
    let mut i = 240;
    while i < pkt.len() {
        let code = pkt[i];
        if code == 255 {
            break;
        }
        if code == 0 {
            i += 1;
            continue;
        }
        let len = *pkt.get(i + 1)? as usize;
        let data = pkt.get(i + 2..i + 2 + len)?;
        match code {
            53 if len >= 1 => msg_type = Some(data[0]),
            54 if len == 4 => server = Ipv4Addr::new(data[0], data[1], data[2], data[3]).to_string(),
            3 if len >= 4 => router = Some(Ipv4Addr::new(data[0], data[1], data[2], data[3]).to_string()),
            6 => {
                for chunk in data.chunks_exact(4) {
                    dns.push(Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]).to_string());
                }
            }
            51 if len == 4 => lease = Some(u32::from_be_bytes([data[0], data[1], data[2], data[3]])),
            _ => {}
        }
        i += 2 + len;
    }
    if msg_type != Some(2) {
        return None; // only DHCPOFFER
    }
    Some(DhcpOffer { server_ip: server, offered_ip: offered, router, dns, lease_s: lease })
}

#[cfg(test)]
pub fn encode_dhcp_offer(xid: u32, server: Ipv4Addr, offered: Ipv4Addr) -> Vec<u8> {
    let mut p = vec![0u8; 240];
    p[0] = 2;
    p[1] = 1;
    p[2] = 6;
    p[4..8].copy_from_slice(&xid.to_be_bytes());
    p[16..20].copy_from_slice(&offered.octets());
    p[20..24].copy_from_slice(&server.octets());
    p[236..240].copy_from_slice(&[99, 130, 83, 99]);
    p.extend_from_slice(&[53, 1, 2]);
    p.extend_from_slice(&[54, 4]);
    p.extend_from_slice(&server.octets());
    p.extend_from_slice(&[51, 4]);
    p.extend_from_slice(&86400u32.to_be_bytes());
    p.push(255);
    p
}

/// Best-effort rogue DHCP check: broadcast DISCOVER, collect OFFERs.
/// More than one distinct server = suspected rogue (or HA pair — verify).
pub fn dhcp_check(collect: Duration) -> DhcpResult {
    let xid = 0x4E4D0001u32;
    // Prefer binding UDP 68 (standard client port; may need admin), else ephemeral.
    let (socket, bound68) = match UdpSocket::bind("0.0.0.0:68") {
        Ok(s) => (s, true),
        Err(_) => match UdpSocket::bind("0.0.0.0:0") {
            Ok(s) => (s, false),
            Err(e) => {
                return DhcpResult {
                    offers: vec![],
                    rogue_suspected: false,
                    note: format!("Could not open UDP socket: {e}"),
                                    }
            }
        },
    };
    let _ = socket.set_broadcast(true);
    let mac = [0x02, 0x4E, 0x4D, 0x00, 0x00, 0x01]; // locally administered
    let _ = socket.send_to(&encode_dhcp_discover(xid, mac), (Ipv4Addr::BROADCAST, 67));
    let deadline = Instant::now() + collect;
    let mut offers: Vec<DhcpOffer> = Vec::new();
    let mut buf = [0u8; 2048];
    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if socket.set_read_timeout(Some(remaining)).is_err() {
            break;
        }
        match socket.recv_from(&mut buf) {
            Ok((n, _)) => {
                if let Some(offer) = parse_dhcp_offer(&buf[..n]) {
                    if !offers.iter().any(|o| o.server_ip == offer.server_ip) {
                        offers.push(offer);
                    }
                }
            }
            Err(_) => break,
        }
    }
    let rogue = offers.len() > 1;
    DhcpResult {
        rogue_suspected: rogue,
        note: if offers.is_empty() {
            format!(
                "No DHCP offers heard{}. Static BAS network, broadcast blocked (Wi-Fi isolation/VPN), or replies need UDP 68 admin bind.",
                if bound68 { "" } else { " (could not bind UDP 68 — try running as admin)" }
            )
        } else if rogue {
            "Multiple DHCP servers answered — suspected rogue DHCP (or HA pair). Verify each server before trusting leases.".into()
        } else {
            "One DHCP server answered — no rogue suspected.".into()
        },
        offers,
            }
}

// ------------------------------------------------------------ SNMP / LLDP

#[derive(Debug, Clone, Serialize)]
pub struct SnmpVar {
    pub oid: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnmpResult {
    pub ip: String,
    pub sys_name: Option<String>,
    pub sys_descr: Option<String>,
    pub interfaces: Vec<String>,
    pub lldp_neighbors: Vec<String>,
    pub confirmed_links: Vec<String>,
    pub note: String,
}

fn ber_len(out: &mut Vec<u8>, len: usize) {
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
}

fn ber_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    ber_len(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

pub fn encode_oid(oid: &str) -> Option<Vec<u8>> {
    let parts: Vec<u32> = oid.split('.').map(|p| p.parse().ok()).collect::<Option<Vec<_>>>()?;
    if parts.len() < 2 {
        return None;
    }
    let mut content = vec![(parts[0] * 40 + parts[1]) as u8];
    for &part in &parts[2..] {
        if part == 0 {
            content.push(0);
            continue;
        }
        let mut stack = Vec::new();
        let mut v = part;
        while v > 0 {
            stack.push((v & 0x7F) as u8);
            v >>= 7;
        }
        for (i, b) in stack.iter().rev().enumerate() {
            content.push(if i + 1 < stack.len() { b | 0x80 } else { *b });
        }
    }
    Some(ber_tlv(0x06, &content))
}

pub fn decode_oid(content: &[u8]) -> String {
    if content.is_empty() {
        return String::new();
    }
    let mut parts = vec![(content[0] / 40) as u32, (content[0] % 40) as u32];
    let mut value: u32 = 0;
    for &b in &content[1..] {
        value = (value << 7) | (b & 0x7F) as u32;
        if b & 0x80 == 0 {
            parts.push(value);
            value = 0;
        }
    }
    parts.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(".")
}

/// SNMP v2c GetRequest (pdu_type 0xA0) / GetNextRequest (0xA1). Read-only.
pub fn encode_snmp_request(community: &str, request_id: i32, pdu_type: u8, oids: &[&str]) -> Option<Vec<u8>> {
    let mut varbinds = Vec::new();
    for oid in oids {
        let mut vb = encode_oid(oid)?;
        vb.extend_from_slice(&ber_tlv(0x05, &[])); // NULL value
        varbinds.extend_from_slice(&ber_tlv(0x30, &vb));
    }
    let mut pdu = Vec::new();
    pdu.extend_from_slice(&ber_tlv(0x02, &request_id.to_be_bytes()));
    pdu.extend_from_slice(&ber_tlv(0x02, &[0])); // error-status
    pdu.extend_from_slice(&ber_tlv(0x02, &[0])); // error-index
    pdu.extend_from_slice(&ber_tlv(0x30, &varbinds));
    let mut msg = Vec::new();
    msg.extend_from_slice(&ber_tlv(0x02, &[1])); // version v2c = 1
    msg.extend_from_slice(&ber_tlv(0x04, community.as_bytes()));
    msg.extend_from_slice(&ber_tlv(pdu_type, &pdu));
    Some(ber_tlv(0x30, &msg))
}

fn read_tlv(data: &[u8], offset: usize) -> Option<(u8, usize, usize)> {
    // returns (tag, content_start, content_end)
    let tag = *data.get(offset)?;
    let first_len = *data.get(offset + 1)? as usize;
    let (len, header) = if first_len & 0x80 == 0 {
        (first_len, 2)
    } else {
        let n = first_len & 0x7F;
        if n == 0 || n > 2 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *data.get(offset + 2 + i)? as usize;
        }
        (len, 2 + n)
    };
    let start = offset + header;
    let end = start + len;
    if end > data.len() {
        return None;
    }
    Some((tag, start, end))
}

fn value_display(tag: u8, content: &[u8]) -> String {
    match tag {
        0x04 => String::from_utf8_lossy(content).trim().to_string(),
        0x02 | 0x41 | 0x42 | 0x43 => {
            let mut v: i64 = if content.first().map(|b| b & 0x80 != 0).unwrap_or(false) && tag == 0x02 { -1 } else { 0 };
            for b in content {
                v = (v << 8) | *b as i64;
            }
            v.to_string()
        }
        0x06 => decode_oid(content),
        0x40 if content.len() == 4 => Ipv4Addr::new(content[0], content[1], content[2], content[3]).to_string(),
        0x05 => "NULL".into(),
        _ => content.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" "),
    }
}

/// Parse an SNMP GetResponse into varbinds.
pub fn parse_snmp_response(pkt: &[u8]) -> Option<Vec<SnmpVar>> {
    let (tag, start, end) = read_tlv(pkt, 0)?;
    if tag != 0x30 {
        return None;
    }
    let mut i = start;
    let (_, _, e) = read_tlv(pkt, i)?; // version
    i = e;
    let (_, _, e) = read_tlv(pkt, i)?; // community
    i = e;
    let (pdu_tag, pdu_start, pdu_end) = read_tlv(pkt, i)?;
    if pdu_tag != 0xA2 {
        return None;
    }
    let mut j = pdu_start;
    for _ in 0..3 {
        let (_, _, e) = read_tlv(pkt, j)?;
        j = e;
    }
    let (list_tag, list_start, list_end) = read_tlv(pkt, j)?;
    if list_tag != 0x30 || list_end > pdu_end || pdu_end > end {
        return None;
    }
    let mut vars = Vec::new();
    let mut k = list_start;
    while k < list_end {
        let (vb_tag, vb_start, vb_end) = read_tlv(pkt, k)?;
        if vb_tag != 0x30 {
            return None;
        }
        let (oid_tag, oid_start, oid_end) = read_tlv(pkt, vb_start)?;
        if oid_tag != 0x06 {
            return None;
        }
        let oid = decode_oid(&pkt[oid_start..oid_end]);
        let (val_tag, val_start, val_end) = read_tlv(pkt, oid_end)?;
        vars.push(SnmpVar {
            oid,
            value: value_display(val_tag, &pkt[val_start..val_end]),
        });
        k = vb_end;
    }
    Some(vars)
}

/// Build a GetResponse (simulator + fixture tests).
#[cfg(test)]
pub fn encode_snmp_response(community: &str, request_id: i32, vars: &[(&str, &str)]) -> Vec<u8> {
    let mut varbinds = Vec::new();
    for (oid, value) in vars {
        let mut vb = encode_oid(oid).unwrap_or_default();
        // numeric values as INTEGER, else OCTET STRING
        if let Ok(n) = value.parse::<i32>() {
            vb.extend_from_slice(&ber_tlv(0x02, &n.to_be_bytes()));
        } else {
            vb.extend_from_slice(&ber_tlv(0x04, value.as_bytes()));
        }
        varbinds.extend_from_slice(&ber_tlv(0x30, &vb));
    }
    let mut pdu = Vec::new();
    pdu.extend_from_slice(&ber_tlv(0x02, &request_id.to_be_bytes()));
    pdu.extend_from_slice(&ber_tlv(0x02, &[0]));
    pdu.extend_from_slice(&ber_tlv(0x02, &[0]));
    pdu.extend_from_slice(&ber_tlv(0x30, &varbinds));
    let mut msg = Vec::new();
    msg.extend_from_slice(&ber_tlv(0x02, &[1]));
    msg.extend_from_slice(&ber_tlv(0x04, community.as_bytes()));
    msg.extend_from_slice(&ber_tlv(0xA2, &pdu));
    ber_tlv(0x30, &msg)
}

fn snmp_query(
    socket: &UdpSocket,
    ip: Ipv4Addr,
    port: u16,
    community: &str,
    pdu_type: u8,
    oids: &[&str],
    timeout: Duration,
) -> Option<Vec<SnmpVar>> {
    let packet = encode_snmp_request(community, 0x4E4D, pdu_type, oids)?;
    socket.connect((ip, port)).ok()?;
    socket.send(&packet).ok()?;
    socket.set_read_timeout(Some(timeout)).ok()?;
    let mut buf = [0u8; 4096];
    let n = socket.recv(&mut buf).ok()?;
    parse_snmp_response(&buf[..n])
}

/// Walk a subtree with GetNext (bounded).
fn snmp_walk(
    socket: &UdpSocket,
    ip: Ipv4Addr,
    port: u16,
    community: &str,
    root: &str,
    max: usize,
    timeout: Duration,
) -> Vec<SnmpVar> {
    let mut out = Vec::new();
    let mut current = root.to_string();
    for _ in 0..max {
        let Some(vars) = snmp_query(socket, ip, port, community, 0xA1, &[&current], timeout) else {
            break;
        };
        let Some(var) = vars.into_iter().next() else { break };
        if !var.oid.starts_with(root) || var.value == "NULL" {
            break;
        }
        current = var.oid.clone();
        out.push(var);
    }
    out
}

pub fn snmp_probe(ip: Ipv4Addr, port: u16, community: &str) -> SnmpResult {
    let timeout = Duration::from_millis(1200);
    let socket = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(e) => {
            return SnmpResult {
                ip: ip.to_string(),
                sys_name: None,
                sys_descr: None,
                interfaces: vec![],
                lldp_neighbors: vec![],
                confirmed_links: vec![],
                note: format!("UDP socket failed: {e}"),
            }
        }
    };
    let base = snmp_query(
        &socket,
        ip,
        port,
        community,
        0xA0,
        &["1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.2.1.0"],
        timeout,
    );
    let Some(base) = base else {
        return SnmpResult {
            ip: ip.to_string(),
            sys_name: None,
            sys_descr: None,
            interfaces: vec![],
            lldp_neighbors: vec![],
            confirmed_links: vec![],
            note: "No SNMP response — check switch IP, UDP 161, read community, and SNMP enabled. Links stay inferred.".into(),
        };
    };
    let get = |oid: &str| base.iter().find(|v| v.oid == oid).map(|v| v.value.clone());
    let ifs = snmp_walk(&socket, ip, port, community, "1.3.6.1.2.1.2.2.1.2", 24, timeout);
    let interfaces: Vec<String> = ifs.iter().map(|v| v.value.clone()).collect();
    // LLDP remote system name: 1.0.8802.1.1.2.1.4.1.1.9
    let lldp = snmp_walk(&socket, ip, port, community, "1.0.8802.1.1.2.1.4.1.1.9", 24, timeout);
    let neighbors: Vec<String> = lldp.iter().map(|v| v.value.clone()).filter(|v| !v.is_empty()).collect();
    let confirmed: Vec<String> = neighbors
        .iter()
        .map(|n| format!("{ip} ⇄ {n} (LLDP-confirmed)"))
        .collect();
    SnmpResult {
        ip: ip.to_string(),
        sys_name: get("1.3.6.1.2.1.1.5.0"),
        sys_descr: get("1.3.6.1.2.1.1.1.0"),
        interfaces,
        lldp_neighbors: neighbors.clone(),
        confirmed_links: confirmed,
        note: if neighbors.is_empty() {
            "SNMP answered; no LLDP neighbors reported — port links stay inferred.".into()
        } else {
            "LLDP neighbors found — those links upgrade to SNMP-confirmed (solid) in topology.".into()
        },
    }
}


// ------------------------------------------------------------ gateway / DNS

#[derive(Debug, Clone, Serialize)]
pub struct GatewayDnsResult {
    pub gateway: Option<String>,
    pub gateway_ms: Option<f64>,
    pub gateway_ok: Option<bool>,
    pub dns_name: String,
    pub dns_resolved: Vec<String>,
    pub dns_ok: bool,
    pub verdict: String,
}

pub fn gateway_dns_test(gateway: Option<Ipv4Addr>, dns_name: &str) -> GatewayDnsResult {
    let gateway_ms = gateway.and_then(|g| super::netutil::ping_once(g, Duration::from_millis(1000)));
    let gateway_ok = gateway.map(|_| gateway_ms.is_some());
    let name = if dns_name.trim().is_empty() { "localhost" } else { dns_name.trim() };
    let resolved: Vec<String> = std::net::ToSocketAddrs::to_socket_addrs(&(name, 80u16))
        .map(|it| it.map(|a| a.ip().to_string()).collect())
        .unwrap_or_default();
    let dns_ok = !resolved.is_empty();
    let verdict = match (gateway_ok, dns_ok) {
        (Some(true), true) => "Gateway answers and name resolution works.".into(),
        (Some(true), false) => "Gateway answers; DNS is the broken step — check DNS server addresses.".into(),
        (Some(false), _) => "Gateway does not answer — check laptop IP/subnet, cable/AP, switch port first.".into(),
        (None, true) => "No gateway configured; name resolution works.".into(),
        (None, false) => "No gateway configured and name resolution fails — check IP settings.".into(),
    };
    GatewayDnsResult { gateway: gateway.map(|g| g.to_string()), gateway_ms, gateway_ok, dns_name: name.into(), dns_resolved: resolved, dns_ok, verdict }
}

// ------------------------------------------------------------ BACnet / Modbus tools

#[derive(Debug, Clone, Serialize)]
pub struct BacnetDiscoveryResult {
    pub devices: Vec<super::bacnet::BacnetDevice>,
    pub note: String,
}

pub fn bacnet_discovery(broadcast: Option<Ipv4Addr>, targets: &[Ipv4Addr], port: u16) -> BacnetDiscoveryResult {
    let devices = super::bacnet::who_is_collect(broadcast, targets, port, Duration::from_millis(1500));
    let note = if devices.is_empty() {
        "No I-Am replies. If BACnet is expected: check UDP port, BBMD/foreign-device, firewall, Wi-Fi/VPN broadcast blocking.".into()
    } else {
        format!("{} BACnet device(s) answered Who-Is.", devices.len())
    };
    BacnetDiscoveryResult { devices, note }
}

#[derive(Debug, Clone, Serialize)]
pub struct ModbusUnitResult {
    pub ip: String,
    pub units: Vec<super::modbus::ModbusDevice>,
    pub note: String,
}

pub fn modbus_unit_scan(ip: Ipv4Addr, port: u16, from: u8, to: u8) -> ModbusUnitResult {
    let (from, to) = if from <= to { (from, to) } else { (to, from) };
    let mut units = Vec::new();
    for unit in from..=to {
        if let Some(d) = super::modbus::identify_unit(ip, port, unit, Duration::from_millis(350)) {
            units.push(d);
        }
        if units.len() >= 32 { break; }
    }
    let note = if units.is_empty() {
        format!("No Modbus unit answered on {ip}:{port} in range {from}–{to} (read-only MEI/FC03 probe).")
    } else {
        format!("{} unit(s) answered on {ip}:{port}.", units.len())
    };
    ModbusUnitResult { ip: ip.to_string(), units, note }
}

/// Verify free-IP candidates: ARP table + ping. A candidate is only
/// suggested when neither answers; reservation check remains manual.
pub fn verify_free_ips(candidates: &[String]) -> Vec<String> {
    let arp = super::netutil::read_arp_table();
    candidates.iter().filter(|c| {
        let Ok(ip) = c.parse::<Ipv4Addr>() else { return false };
        !arp.iter().any(|(a, _)| *a == ip)
            && super::netutil::ping_once(ip, Duration::from_millis(400)).is_none()
    }).cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subnet_math() {
        let info = subnet_calc("192.168.1.10/24", Some("192.168.1.77")).unwrap();
        assert_eq!(info.network, "192.168.1.0");
        assert_eq!(info.broadcast, "192.168.1.255");
        assert_eq!(info.host_count, 254);
        assert_eq!(info.contains, Some(true));
        assert_eq!(subnet_calc("10.0.0.1/255.255.255.0", None).unwrap().cidr, "10.0.0.0/24");
    }

    #[test]
    fn duplicates_and_free_ip() {
        let entries = vec![
            IpMac { ip: "192.168.1.21".into(), mac: Some("AA:BB:CC:00:00:01".into()) },
            IpMac { ip: "192.168.1.21".into(), mac: Some("AA:BB:CC:00:00:02".into()) },
            IpMac { ip: "192.168.1.22".into(), mac: Some("AA:BB:CC:00:00:03".into()) },
        ];
        let dups = find_duplicates(&entries);
        assert_eq!(dups.len(), 1);
        assert_eq!(dups[0].macs.len(), 2);
        let free = suggest_free_ips(
            "192.168.1.0/24",
            &["192.168.1.10".into(), "192.168.1.11".into()],
            &["192.168.1.1".into()],
            3,
        )
        .unwrap();
        assert_eq!(free, vec!["192.168.1.12", "192.168.1.13", "192.168.1.14"]);
    }

    #[test]
    fn dhcp_offer_roundtrip() {
        let pkt = encode_dhcp_offer(7, Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(192, 168, 1, 120));
        let offer = parse_dhcp_offer(&pkt).unwrap();
        assert_eq!(offer.server_ip, "192.168.1.1");
        assert_eq!(offer.offered_ip, "192.168.1.120");
        assert_eq!(offer.lease_s, Some(86400));
        assert!(parse_dhcp_offer(&encode_dhcp_discover(7, [2, 0, 0, 0, 0, 1])).is_none());
    }

    #[test]
    fn snmp_ber_roundtrip() {
        let req = encode_snmp_request("public", 42, 0xA0, &["1.3.6.1.2.1.1.5.0"]).unwrap();
        assert_eq!(req[0], 0x30);
        let resp = encode_snmp_response(
            "public",
            42,
            &[("1.3.6.1.2.1.1.5.0", "BAS-SWITCH-01"), ("1.3.6.1.2.1.2.1.0", "24")],
        );
        let vars = parse_snmp_response(&resp).unwrap();
        assert_eq!(vars[0].oid, "1.3.6.1.2.1.1.5.0");
        assert_eq!(vars[0].value, "BAS-SWITCH-01");
        assert_eq!(vars[1].value, "24");
        assert_eq!(decode_oid(&encode_oid("1.0.8802.1.1.2.1.4.1.1.9").unwrap()[2..]), "1.0.8802.1.1.2.1.4.1.1.9");
    }
}
