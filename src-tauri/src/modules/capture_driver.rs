//! Slice 6: optional passive-capture driver detection + capture import.
//!
//! Detection only (no dlopen, no unsafe): Npcap on Windows (install
//! paths + registry probe), libpcap on macOS/Linux (well-known library
//! paths). Free Npcap is NEVER bundled — redistribution needs an OEM
//! license; the UI guides the user to install it themselves.
//!
//! Live passive capture is not compiled into this build: a `pcap`
//! dependency would break CI machines without libpcap dev libraries.
//! Instead, passive evidence is usable today by importing a
//! `.pcap` / `.pcapng` file captured with Wireshark/tcpdump (or a
//! switch mirror/SPAN port): Ethernet / Linux-cooked / raw-IP /
//! LINKTYPE_USER0 packets are decoded (ARP, BACnet/IP, Modbus TCP,
//! ICMP, other UDP/TCP) into the unified Section 3 frame timeline.
//! Active probes and serial capture work without any driver.

use super::serial::{hex_string, FrameRecord};
use serde::Serialize;
use std::path::Path;

pub const OPTIONAL: bool = true;
/// Import size guard: evidence files, not multi-GB backbone captures.
pub const MAX_IMPORT_BYTES: usize = 64 * 1024 * 1024;
/// Frames kept from one import (grouping keeps the timeline readable).
pub const MAX_IMPORT_FRAMES: usize = 5_000;

#[derive(Serialize, Clone, Debug)]
pub struct DriverStatus {
    pub os: String,
    pub driver_name: String,
    pub detected: bool,
    pub detail: String,
    pub paths_checked: Vec<String>,
    pub found_paths: Vec<String>,
    pub install_url: String,
    pub install_guide: Vec<String>,
    pub permission_note: String,
    /// Honest state of this build: live passive capture is not compiled
    /// in; import of .pcap/.pcapng is the passive-evidence path.
    pub live_passive_available: bool,
    pub passive_note: String,
    pub import_supported: bool,
}

fn existing(paths: &[&str]) -> (Vec<String>, Vec<String>) {
    let checked: Vec<String> = paths.iter().map(|p| p.to_string()).collect();
    let found: Vec<String> = paths
        .iter()
        .filter(|p| Path::new(p).exists())
        .map(|p| p.to_string())
        .collect();
    (checked, found)
}

pub fn driver_status() -> DriverStatus {
    let passive_note = "Live passive capture is not compiled into this build. \
        Capture with Wireshark/tcpdump (switch mirror/SPAN port for other devices' unicast), \
        then Import .pcap/.pcapng in Section 3 — decoded into the same timeline. \
        Active probes + serial capture need no driver."
        .to_string();
    if cfg!(target_os = "windows") {
        let (checked, mut found) = existing(&[
            r"C:\Windows\System32\Npcap\wpcap.dll",
            r"C:\Windows\SysWOW64\Npcap\wpcap.dll",
            r"C:\Windows\System32\wpcap.dll",
            r"C:\Program Files\Npcap",
        ]);
        // Registry probe (read-only): HKLM\SOFTWARE\Npcap exists when
        // Npcap is installed.
        let reg_ok = std::process::Command::new("reg")
            .args(["query", r"HKLM\SOFTWARE\Npcap"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if reg_ok {
            found.push(r"HKLM\SOFTWARE\Npcap (registry)".to_string());
        }
        let detected = !found.is_empty();
        DriverStatus {
            os: "windows".into(),
            driver_name: "Npcap".into(),
            detected,
            detail: if detected {
                format!("Npcap detected: {}", found.join(", "))
            } else {
                "Npcap not detected (no wpcap.dll / registry key). Active probes and serial capture still work.".into()
            },
            paths_checked: checked,
            found_paths: found,
            install_url: "https://npcap.com/#download".into(),
            install_guide: vec![
                "Download the free Npcap installer from the official site (link opens in browser).".into(),
                "Run it as administrator; keep 'Support raw 802.11 traffic' off unless you need Wi-Fi monitor mode.".into(),
                "BAS NetMap never bundles Npcap — its free license does not allow redistribution.".into(),
                "Restart BAS NetMap, then re-check here.".into(),
            ],
            permission_note: "Passive capture needs administrator rights (or Npcap installed with 'non-admin capture' allowed). A mirror/SPAN switch port is needed to see other devices' unicast traffic.".into(),
            live_passive_available: false,
            passive_note,
            import_supported: true,
        }
    } else if cfg!(target_os = "macos") {
        let (checked, found) = existing(&[
            "/usr/lib/libpcap.A.dylib",
            "/usr/lib/libpcap.dylib",
            "/opt/homebrew/lib/libpcap.dylib",
            "/usr/local/lib/libpcap.dylib",
        ]);
        let detected = !found.is_empty();
        DriverStatus {
            os: "macos".into(),
            driver_name: "libpcap (built into macOS)".into(),
            detected,
            detail: if detected {
                format!("libpcap present: {}", found.join(", "))
            } else {
                "libpcap not found in the usual locations (it ships with macOS; check /usr/lib).".into()
            },
            paths_checked: checked,
            found_paths: found,
            install_url: "https://www.wireshark.org/download.html".into(),
            install_guide: vec![
                "libpcap ships with macOS — nothing to install for capture-file import.".into(),
                "For live capture in Wireshark, install Wireshark + the ChmodBPF helper it offers.".into(),
            ],
            permission_note: "Live capture reads /dev/bpf* devices: needs admin rights or the access_bpf group (Wireshark's ChmodBPF). A mirror/SPAN switch port is needed for other devices' unicast.".into(),
            live_passive_available: false,
            passive_note,
            import_supported: true,
        }
    } else {
        let (checked, found) = existing(&[
            "/usr/lib/x86_64-linux-gnu/libpcap.so.1",
            "/usr/lib/aarch64-linux-gnu/libpcap.so.1",
            "/usr/lib64/libpcap.so.1",
            "/usr/lib/libpcap.so.1",
            "/usr/local/lib/libpcap.so.1",
        ]);
        let detected = !found.is_empty();
        DriverStatus {
            os: "linux".into(),
            driver_name: "libpcap".into(),
            detected,
            detail: if detected {
                format!("libpcap present: {}", found.join(", "))
            } else {
                "libpcap not detected. Install it with your package manager, or just import a capture file — import needs no driver.".into()
            },
            paths_checked: checked,
            found_paths: found,
            install_url: "https://www.tcpdump.org/".into(),
            install_guide: vec![
                "Debian/Ubuntu: sudo apt install libpcap0.8 tcpdump (or wireshark).".into(),
                "Fedora/RHEL: sudo dnf install libpcap tcpdump.".into(),
                "Importing .pcap/.pcapng in BAS NetMap needs no driver at all.".into(),
            ],
            permission_note: "Live capture needs CAP_NET_RAW/CAP_NET_ADMIN (root, or setcap on tcpdump/dumpcap, or the wireshark group). A mirror/SPAN switch port is needed for other devices' unicast.".into(),
            live_passive_available: false,
            passive_note,
            import_supported: true,
        }
    }
}

// ------------------------------------------------------------ import

#[derive(Serialize, Clone, Debug)]
pub struct ImportResult {
    pub file_name: String,
    pub format: String,
    pub link_types: Vec<u32>,
    pub packet_count: usize,
    pub skipped: usize,
    pub truncated: bool,
    pub summary: String,
    pub frames: Vec<FrameRecord>,
}

struct Packet {
    ts_utc_ms: i64,
    link_type: u32,
    data: Vec<u8>,
    comment: Option<String>,
}

fn u16e(b: &[u8], le: bool) -> u16 {
    if le { u16::from_le_bytes([b[0], b[1]]) } else { u16::from_be_bytes([b[0], b[1]]) }
}
fn u32e(b: &[u8], le: bool) -> u32 {
    if le {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    } else {
        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
    }
}

/// Classic libpcap format. Magic decides endianness + timestamp unit.
fn parse_pcap(bytes: &[u8]) -> Result<Vec<Packet>, String> {
    if bytes.len() < 24 {
        return Err("File too small to be a .pcap capture".into());
    }
    let (le, nano) = match &bytes[0..4] {
        [0xa1, 0xb2, 0xc3, 0xd4] => (false, false),
        [0xd4, 0xc3, 0xb2, 0xa1] => (true, false),
        [0xa1, 0xb2, 0x3c, 0x4d] => (false, true),
        [0x4d, 0x3c, 0xb2, 0xa1] => (true, true),
        _ => return Err("Not a .pcap or .pcapng file (bad magic)".into()),
    };
    let link_type = u32e(&bytes[20..24], le);
    let mut packets = Vec::new();
    let mut off = 24usize;
    while off + 16 <= bytes.len() {
        let ts_sec = u32e(&bytes[off..off + 4], le) as i64;
        let ts_frac = u32e(&bytes[off + 4..off + 8], le) as i64;
        let cap_len = u32e(&bytes[off + 8..off + 12], le) as usize;
        off += 16;
        if cap_len > 16 * 1024 * 1024 || off + cap_len > bytes.len() {
            return Err(format!(
                "Truncated/corrupt .pcap at packet {} (captured length {cap_len})",
                packets.len() + 1
            ));
        }
        let frac_ms = if nano { ts_frac / 1_000_000 } else { ts_frac / 1_000 };
        packets.push(Packet {
            ts_utc_ms: ts_sec * 1000 + frac_ms,
            link_type,
            data: bytes[off..off + cap_len].to_vec(),
            comment: None,
        });
        off += cap_len;
    }
    Ok(packets)
}

/// pcapng: Section Header / Interface Description / Enhanced + Simple
/// Packet blocks. Handles our own LINKTYPE_USER0 serial exports
/// (protocol/summary ride in the epb_comment option).
fn parse_pcapng(bytes: &[u8]) -> Result<Vec<Packet>, String> {
    if bytes.len() < 28 || &bytes[0..4] != [0x0a, 0x0d, 0x0d, 0x0a] {
        return Err("Not a .pcapng file (bad section header)".into());
    }
    // Byte-order magic at offset 8: 0x1A2B3C4D stored in file order.
    let le = match &bytes[8..12] {
        [0x4d, 0x3c, 0x2b, 0x1a] => true,
        [0x1a, 0x2b, 0x3c, 0x4d] => false,
        _ => return Err("Corrupt .pcapng byte-order magic".into()),
    };
    // (link_type, ts_resolution exponent: 10^-n seconds, default 6)
    let mut interfaces: Vec<(u32, u32)> = Vec::new();
    let mut packets = Vec::new();
    let mut off = 0usize;
    while off + 12 <= bytes.len() {
        let block_type = u32e(&bytes[off..off + 4], le);
        let total_len = u32e(&bytes[off + 4..off + 8], le) as usize;
        if total_len < 12 || off + total_len > bytes.len() {
            return Err(format!(
                "Truncated/corrupt .pcapng block at offset {off} (length {total_len})"
            ));
        }
        let body = &bytes[off + 8..off + total_len - 4];
        match block_type {
            0x0A0D0D0A => {} // section header (single-section files)
            1 if body.len() >= 8 => {
                // Interface Description: linktype, reserved, snaplen, options
                let link_type = u16e(&body[0..2], le) as u32;
                let mut ts_resol = 6u32;
                for (code, value) in parse_options(&body[8..], le) {
                    if code == 9 && !value.is_empty() {
                        // if_tsresol: high bit set = power of two (rare);
                        // treat low 7 bits as the 10^-n exponent either way.
                        ts_resol = (value[0] & 0x7f) as u32;
                    }
                }
                interfaces.push((link_type, ts_resol));
            }
            6 if body.len() >= 20 => {
                // Enhanced Packet: interface, ts hi/lo, cap len, pkt len
                let iface = u32e(&body[0..4], le) as usize;
                let ts = ((u32e(&body[4..8], le) as u64) << 32) | u32e(&body[8..12], le) as u64;
                let cap_len = u32e(&body[12..16], le) as usize;
                if 20 + cap_len > body.len() {
                    return Err("Truncated .pcapng enhanced packet".into());
                }
                let (link_type, ts_resol) = interfaces.get(iface).copied().unwrap_or((1, 6));
                let padded = (cap_len + 3) & !3;
                let comment = parse_options(&body[(20 + padded).min(body.len())..], le)
                    .into_iter()
                    .find(|(code, _)| *code == 1)
                    .and_then(|(_, v)| String::from_utf8(v).ok());
                packets.push(Packet {
                    ts_utc_ms: ts_to_ms(ts, ts_resol),
                    link_type,
                    data: body[20..20 + cap_len].to_vec(),
                    comment,
                });
            }
            3 if body.len() >= 4 => {
                // Simple Packet: original length, then data (no timestamp)
                let orig_len = u32e(&body[0..4], le) as usize;
                let cap_len = orig_len.min(body.len() - 4);
                let (link_type, _) = interfaces.first().copied().unwrap_or((1, 6));
                packets.push(Packet {
                    ts_utc_ms: 0,
                    link_type,
                    data: body[4..4 + cap_len].to_vec(),
                    comment: None,
                });
            }
            _ => {} // name resolution, stats, custom blocks: skip
        }
        off += total_len;
    }
    Ok(packets)
}

fn ts_to_ms(ts: u64, ts_resol: u32) -> i64 {
    // ts counts 10^-ts_resol seconds.
    let ms = match ts_resol {
        0..=3 => ts * 10u64.pow(3 - ts_resol),
        _ => ts / 10u64.pow((ts_resol - 3).min(9)),
    };
    ms as i64
}

fn parse_options(bytes: &[u8], le: bool) -> Vec<(u16, Vec<u8>)> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 4 <= bytes.len() {
        let code = u16e(&bytes[off..off + 2], le);
        let len = u16e(&bytes[off + 2..off + 4], le) as usize;
        off += 4;
        if code == 0 {
            break;
        }
        if off + len > bytes.len() {
            break;
        }
        out.push((code, bytes[off..off + len].to_vec()));
        off += (len + 3) & !3;
    }
    out
}

// ------------------------------------------------------------ decode

fn mac(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(":")
}
fn ipv4(b: &[u8]) -> String {
    format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
}

struct DecodedPacket {
    protocol: String,
    filter: String,
    summary: String,
    error: bool,
    group_key: String,
    decode: String,
    explain: String,
}

fn unknown(summary: String, decode: String, group: &str) -> DecodedPacket {
    DecodedPacket {
        protocol: "Unknown".into(),
        filter: "unknown".into(),
        summary,
        error: false,
        group_key: format!("import-{group}"),
        decode,
        explain: "Imported packet BAS NetMap does not decode further. Open the same file in Wireshark for full dissection; check whether this traffic belongs on the BAS network.".into(),
    }
}

fn decode_arp(p: &[u8]) -> Option<DecodedPacket> {
    if p.len() < 28 {
        return None;
    }
    let op = u16::from_be_bytes([p[6], p[7]]);
    let sender_mac = mac(&p[8..14]);
    let sender_ip = ipv4(&p[14..18]);
    let target_ip = ipv4(&p[24..28]);
    let (what, summary) = match op {
        1 => ("request", format!("ARP who-has {target_ip} · tell {sender_ip}")),
        2 => ("reply", format!("ARP {sender_ip} is-at {sender_mac}")),
        _ => ("other", format!("ARP op {op} {sender_ip} → {target_ip}")),
    };
    Some(DecodedPacket {
        protocol: "ARP".into(),
        filter: "unknown".into(),
        summary,
        error: false,
        group_key: format!("import-arp-{op}-{sender_ip}-{target_ip}"),
        decode: format!("ARP {what} · sender {sender_ip} ({sender_mac}) · target {target_ip}"),
        explain: "Address resolution on the local segment. Repeated replies for one IP from two MACs mean a duplicate-IP conflict — check the advisor duplicate-IP finding.".into(),
    })
}

fn bacnet_service(apdu_type: u8, service: u8) -> &'static str {
    match (apdu_type, service) {
        (1, 0) => "I-Am",
        (1, 1) => "I-Have",
        (1, 7) => "Who-Has",
        (1, 8) => "Who-Is",
        (0, 12) => "ReadProperty",
        (0, 14) => "ReadPropertyMultiple",
        (0, 15) => "WriteProperty",
        (0, 5) => "SubscribeCOV",
        (3, _) => "Simple-ACK",
        (4, _) => "Complex-ACK",
        (5, _) => "Error",
        (6, _) => "Reject",
        (7, _) => "Abort",
        _ => "service",
    }
}

fn decode_bacnet(src: &str, dst: &str, p: &[u8]) -> DecodedPacket {
    // BVLC (0x81, function, length) + NPDU + APDU.
    let mut summary = format!("BACnet/IP {src} → {dst}");
    let mut decode = format!("BACnet/IP UDP 47808 · {src} → {dst} · {} bytes", p.len());
    let mut error = false;
    if p.len() >= 4 && p[0] == 0x81 {
        let function = match p[1] {
            0x0a => "Original-Unicast",
            0x0b => "Original-Broadcast",
            0x04 => "Forwarded-NPDU (BBMD)",
            0x01 => "Write-Broadcast-Distribution-Table",
            0x02 => "Read-Broadcast-Distribution-Table",
            0x06 => "Register-Foreign-Device",
            _ => "BVLC",
        };
        decode = format!("BVLC {function} · {src} → {dst}");
        // NPDU: version, control, optional DNET/DLEN/DADR, SNET/SLEN/SADR, hop
        let mut off = 4;
        if p.len() > off + 1 && p[off] == 0x01 {
            let control = p[off + 1];
            off += 2;
            if control & 0x20 != 0 && p.len() >= off + 3 {
                let dlen = p[off + 2] as usize;
                off += 3 + dlen + 1; // DNET+DLEN+DADR+hop count
            }
            if control & 0x08 != 0 && p.len() >= off + 3 {
                let slen = p[off + 2] as usize;
                off += 3 + slen;
            }
            if control & 0x80 != 0 {
                summary = format!("BACnet network-layer message {src} → {dst}");
            } else if p.len() > off {
                let apdu_type = p[off] >> 4;
                let service_off = match apdu_type {
                    0 => off + 3, // confirmed: type, max-seg/apdu, invoke, service
                    1 => off + 1, // unconfirmed: type, service
                    2 => off + 2, // simple ACK: type, invoke, service
                    3 => off + 2,
                    4 => off + 2,
                    5..=7 => off + 2,
                    _ => off + 1,
                };
                if p.len() > service_off {
                    let service = p[service_off];
                    let name = bacnet_service(apdu_type, service);
                    summary = format!("BACnet {name} {src} → {dst}");
                    decode = format!("{decode} · APDU type {apdu_type} · {name} (service {service})");
                    error = apdu_type >= 5;
                    if apdu_type == 1 && service == 0 {
                        // I-Am: object id tag 0xC4 + 4 bytes (type 8, instance)
                        if let Some(pos) = p.windows(5).position(|w| w[0] == 0xc4) {
                            let oid = u32::from_be_bytes([
                                p[pos + 1], p[pos + 2], p[pos + 3], p[pos + 4],
                            ]);
                            let instance = oid & 0x3f_ffff;
                            summary = format!("BACnet I-Am instance {instance} · {src}");
                            decode = format!("{decode} · device instance {instance}");
                        }
                    }
                }
            }
        }
    }
    DecodedPacket {
        protocol: "BACnet/IP".into(),
        filter: "bacnet".into(),
        summary,
        error,
        group_key: format!("import-bacnet-{src}-{dst}-{}", if error { "err" } else { "ok" }),
        decode,
        explain: "BACnet/IP traffic from the imported capture. Who-Is without I-Am replies points to broadcast blocked by AP/VPN, wrong UDP port, or devices offline. Error/Reject/Abort APDUs mean the device refused the request — check object/property and segmentation.".into(),
    }
}

fn decode_modbus_tcp(src: &str, dst: &str, p: &[u8]) -> DecodedPacket {
    let mut summary = format!("Modbus TCP {src} → {dst}");
    let mut decode = format!("Modbus TCP · {src} → {dst} · {} bytes", p.len());
    let mut error = false;
    if p.len() >= 8 {
        let trans = u16::from_be_bytes([p[0], p[1]]);
        let unit = p[6];
        let fc = p[7];
        if fc & 0x80 != 0 && p.len() >= 9 {
            error = true;
            summary = format!("Modbus TCP exception {:02} · unit {unit} · {src}", p[8]);
            decode = format!(
                "MBAP trans {trans} · unit {unit} · FC{:02} exception {:02} (illegal function/address/value or device failure)",
                fc & 0x7f,
                p[8]
            );
        } else {
            summary = format!("Modbus TCP FC{fc:02} unit {unit} · {src} → {dst}");
            decode = format!("MBAP trans {trans} · unit {unit} · function {fc}");
        }
    }
    DecodedPacket {
        protocol: "Modbus TCP".into(),
        filter: "modbus".into(),
        summary,
        error,
        group_key: format!("import-modbus-{src}-{dst}-{}", if error { "exc" } else { "ok" }),
        decode,
        explain: "Modbus TCP from the imported capture. Exception 02 = illegal data address: verify the vendor register map and 40001 offset. Requests without responses mean the slave/gateway is offline or the unit ID is wrong.".into(),
    }
}

fn decode_ipv4(p: &[u8]) -> Option<DecodedPacket> {
    if p.len() < 20 || p[0] >> 4 != 4 {
        return None;
    }
    let ihl = ((p[0] & 0x0f) as usize) * 4;
    if p.len() < ihl {
        return None;
    }
    let proto = p[9];
    let src = ipv4(&p[12..16]);
    let dst = ipv4(&p[16..20]);
    let payload = &p[ihl..];
    match proto {
        17 if payload.len() >= 8 => {
            let sport = u16::from_be_bytes([payload[0], payload[1]]);
            let dport = u16::from_be_bytes([payload[2], payload[3]]);
            let data = &payload[8..];
            if sport == 47808 || dport == 47808 {
                Some(decode_bacnet(&src, &dst, data))
            } else {
                Some(unknown(
                    format!("UDP {src}:{sport} → {dst}:{dport}"),
                    format!("IPv4 UDP · {src}:{sport} → {dst}:{dport} · {} bytes", data.len()),
                    &format!("udp-{sport}-{dport}"),
                ))
            }
        }
        6 if payload.len() >= 20 => {
            let sport = u16::from_be_bytes([payload[0], payload[1]]);
            let dport = u16::from_be_bytes([payload[2], payload[3]]);
            let data_off = ((payload[12] >> 4) as usize) * 4;
            let data = if payload.len() > data_off { &payload[data_off..] } else { &[] };
            if (sport == 502 || dport == 502) && !data.is_empty() {
                Some(decode_modbus_tcp(&src, &dst, data))
            } else {
                Some(unknown(
                    format!("TCP {src}:{sport} → {dst}:{dport}"),
                    format!("IPv4 TCP · {src}:{sport} → {dst}:{dport} · {} payload bytes", data.len()),
                    &format!("tcp-{sport}-{dport}"),
                ))
            }
        }
        1 if !payload.is_empty() => {
            let what = match payload[0] {
                8 => "echo request",
                0 => "echo reply",
                3 => "destination unreachable",
                _ => "message",
            };
            Some(DecodedPacket {
                protocol: "ICMP".into(),
                filter: "unknown".into(),
                summary: format!("ICMP {what} {src} → {dst}"),
                error: payload[0] == 3,
                group_key: format!("import-icmp-{}-{src}-{dst}", payload[0]),
                decode: format!("ICMP type {} · {src} → {dst}", payload[0]),
                explain: "Ping traffic from the imported capture. Destination-unreachable means the target (or its port) refused — device offline, wrong subnet, or firewall.".into(),
            })
        }
        _ => Some(unknown(
            format!("IPv4 proto {proto} {src} → {dst}"),
            format!("IPv4 protocol {proto} · {src} → {dst} · {} bytes", p.len()),
            &format!("ip-{proto}"),
        )),
    }
}

fn decode_packet(pkt: &Packet) -> Option<DecodedPacket> {
    let data = &pkt.data;
    match pkt.link_type {
        // LINKTYPE_USER0: BAS NetMap serial frames (comment carries
        // "protocol · summary" from the pcapng export).
        147 => {
            let comment = pkt.comment.clone().unwrap_or_default();
            let (protocol, summary) = match comment.split_once(" | ") {
                Some((a, b)) => (a.to_string(), b.to_string()),
                None => ("Serial (imported)".to_string(), "Serial frame (LINKTYPE_USER0)".to_string()),
            };
            let filter = if protocol.contains("MS/TP") {
                "mstp"
            } else if protocol.contains("Modbus") {
                "modbus"
            } else if protocol.contains("BACnet") {
                "bacnet"
            } else {
                "unknown"
            };
            Some(DecodedPacket {
                error: summary.to_lowercase().contains("error")
                    || summary.to_lowercase().contains("exception")
                    || summary.to_lowercase().contains("timeout"),
                group_key: format!("import-user0-{}", summary.replace(' ', "-")),
                decode: format!("Imported serial frame · {protocol} · {} bytes", data.len()),
                explain: "Serial frame imported from a BAS NetMap .pcapng export. Decode detail lives in the original session; re-import the .basnet for full evidence.".into(),
                protocol,
                filter: filter.into(),
                summary,
            })
        }
        1 => {
            // Ethernet II (+ optional 802.1Q VLAN tag)
            if data.len() < 14 {
                return None;
            }
            let dst_mac = mac(&data[0..6]);
            let src_mac = mac(&data[6..12]);
            let mut ethertype = u16::from_be_bytes([data[12], data[13]]);
            let mut off = 14;
            if ethertype == 0x8100 && data.len() >= 18 {
                ethertype = u16::from_be_bytes([data[16], data[17]]);
                off = 18;
            }
            let payload = &data[off..];
            match ethertype {
                0x0806 => decode_arp(payload),
                0x0800 => decode_ipv4(payload),
                _ => Some(unknown(
                    format!("Ethernet 0x{ethertype:04X} {src_mac} → {dst_mac}"),
                    format!("Ethertype 0x{ethertype:04X} · {src_mac} → {dst_mac} · {} bytes", data.len()),
                    &format!("eth-{ethertype:04x}"),
                )),
            }
        }
        113 if data.len() >= 16 => {
            // Linux cooked capture v1: protocol at bytes 14..16
            let proto = u16::from_be_bytes([data[14], data[15]]);
            match proto {
                0x0806 => decode_arp(&data[16..]),
                0x0800 => decode_ipv4(&data[16..]),
                _ => Some(unknown(
                    format!("Linux-cooked 0x{proto:04X}"),
                    format!("LINKTYPE_LINUX_SLL · protocol 0x{proto:04X} · {} bytes", data.len()),
                    &format!("sll-{proto:04x}"),
                )),
            }
        }
        276 if data.len() >= 20 => {
            // Linux cooked v2: protocol first 2 bytes, header 20 bytes
            let proto = u16::from_be_bytes([data[0], data[1]]);
            match proto {
                0x0806 => decode_arp(&data[20..]),
                0x0800 => decode_ipv4(&data[20..]),
                _ => Some(unknown(
                    format!("Linux-cooked-v2 0x{proto:04X}"),
                    format!("LINKTYPE_LINUX_SLL2 · protocol 0x{proto:04X} · {} bytes", data.len()),
                    &format!("sll2-{proto:04x}"),
                )),
            }
        }
        101 | 12 => decode_ipv4(data), // raw IPv4
        0 if data.len() >= 4 => decode_ipv4(&data[4..]), // BSD loopback AF header
        _ => Some(unknown(
            format!("Link type {} packet · {} bytes", pkt.link_type, data.len()),
            format!("Unsupported link type {} for decode; raw hex kept. Re-capture as Ethernet if possible.", pkt.link_type),
            &format!("link-{}", pkt.link_type),
        )),
    }
}

/// Parse + decode an imported capture file into timeline frames.
/// `utc_offset_min` is the importing device's offset, stored per frame
/// like every other frame (timestamps themselves are UTC in the file).
pub fn import_capture(
    file_name: &str,
    bytes: &[u8],
    utc_offset_min: i32,
) -> Result<ImportResult, String> {
    if bytes.len() > MAX_IMPORT_BYTES {
        return Err(format!(
            "Capture file is {} MB — import limit is {} MB. Filter in Wireshark (e.g. bacnet or modbus) and export a smaller file.",
            bytes.len() / (1024 * 1024),
            MAX_IMPORT_BYTES / (1024 * 1024)
        ));
    }
    let (format, packets) = if bytes.starts_with(&[0x0a, 0x0d, 0x0d, 0x0a]) {
        ("pcapng", parse_pcapng(bytes)?)
    } else {
        ("pcap", parse_pcap(bytes)?)
    };
    let packet_count = packets.len();
    let mut link_types: Vec<u32> = Vec::new();
    let mut frames = Vec::new();
    let mut skipped = 0usize;
    for (i, pkt) in packets.iter().enumerate() {
        if !link_types.contains(&pkt.link_type) {
            link_types.push(pkt.link_type);
        }
        if frames.len() >= MAX_IMPORT_FRAMES {
            skipped += 1;
            continue;
        }
        match decode_packet(pkt) {
            Some(d) => frames.push(FrameRecord {
                id: format!("import-{}", i + 1),
                ts_utc_ms: pkt.ts_utc_ms,
                utc_offset_min,
                source: "import".into(),
                protocol: d.protocol,
                filter: d.filter,
                summary: d.summary,
                error: d.error,
                group_key: d.group_key,
                decode: d.decode,
                hex: hex_string(&pkt.data[..pkt.data.len().min(96)]),
                explain: d.explain,
                raw: pkt.data.clone(),
            }),
            None => skipped += 1,
        }
    }
    let truncated = packet_count > MAX_IMPORT_FRAMES;
    let errors = frames.iter().filter(|f| f.error).count();
    Ok(ImportResult {
        file_name: file_name.to_string(),
        format: format.into(),
        link_types,
        packet_count,
        skipped,
        truncated,
        summary: format!(
            "Imported {file_name} ({format}): {packet_count} packets → {} frames ({errors} errors){}",
            frames.len(),
            if truncated {
                format!(" · first {MAX_IMPORT_FRAMES} kept, filter the capture for the rest")
            } else {
                String::new()
            }
        ),
        frames,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::serial::build_pcapng;

    fn eth(ethertype: u16, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // dst broadcast
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // src
        ];
        f.extend_from_slice(&ethertype.to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    fn ipv4_udp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, data: &[u8]) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 0, 0, 1, 0, 0, 64, 17, 0, 0];
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(&sport.to_be_bytes());
        p.extend_from_slice(&dport.to_be_bytes());
        p.extend_from_slice(&((8 + data.len()) as u16).to_be_bytes());
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(data);
        p
    }

    fn pcap_le(packets: &[(u32, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]); // LE, microseconds
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(&0i32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&262_144u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes()); // LINKTYPE_ETHERNET
        for (ts, pkt) in packets {
            out.extend_from_slice(&ts.to_le_bytes());
            out.extend_from_slice(&500_000u32.to_le_bytes());
            out.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
            out.extend_from_slice(&(pkt.len() as u32).to_le_bytes());
            out.extend_from_slice(pkt);
        }
        out
    }

    #[test]
    fn driver_status_is_honest() {
        let s = driver_status();
        assert!(s.import_supported);
        assert!(!s.live_passive_available, "live passive must not be faked");
        assert!(!s.install_url.is_empty());
        assert!(s.passive_note.contains("Import"));
        assert!(!s.paths_checked.is_empty());
    }

    #[test]
    fn import_pcap_bacnet_modbus_arp() {
        // BACnet Who-Is broadcast: BVLC 81 0B len, NPDU 01 20 FFFF 00 FF, APDU 10 08
        let whois = eth(
            0x0800,
            &ipv4_udp(
                [192, 168, 1, 10],
                [192, 168, 1, 255],
                47808,
                47808,
                &[0x81, 0x0b, 0x00, 0x0c, 0x01, 0x20, 0xff, 0xff, 0x00, 0xff, 0x10, 0x08],
            ),
        );
        // BACnet I-Am instance 2101: BVLC 81 0A, NPDU 01 00, APDU 10 00 C4 02000835...
        let iam = eth(
            0x0800,
            &ipv4_udp(
                [192, 168, 1, 21],
                [192, 168, 1, 255],
                47808,
                47808,
                &[
                    0x81, 0x0a, 0x00, 0x14, 0x01, 0x00, 0x10, 0x00, 0xc4, 0x02, 0x00, 0x08,
                    0x35, 0x22, 0x05, 0xc4, 0x91, 0x00, 0x21, 0x64,
                ],
            ),
        );
        // Modbus TCP exception over TCP: build minimal IPv4/TCP
        let mut tcp = vec![0x45, 0, 0, 0, 0, 2, 0, 0, 64, 6, 0, 0];
        tcp.extend_from_slice(&[192, 168, 1, 50]);
        tcp.extend_from_slice(&[192, 168, 1, 10]);
        tcp.extend_from_slice(&502u16.to_be_bytes());
        tcp.extend_from_slice(&40000u16.to_be_bytes());
        tcp.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2, 0x50, 0x18, 0, 0, 0, 0, 0, 0]);
        tcp.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x83, 0x02]);
        let modbus_exc = eth(0x0800, &tcp);
        // ARP reply 192.168.1.21 is-at 00:11:22:33:44:55
        let mut arp = vec![0, 1, 0x08, 0x00, 6, 4, 0, 2];
        arp.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        arp.extend_from_slice(&[192, 168, 1, 21]);
        arp.extend_from_slice(&[0xaa; 6]);
        arp.extend_from_slice(&[192, 168, 1, 10]);
        let arp_pkt = eth(0x0806, &arp);

        let bytes = pcap_le(&[
            (1_767_000_000, whois),
            (1_767_000_001, iam),
            (1_767_000_002, modbus_exc),
            (1_767_000_003, arp_pkt),
        ]);
        let r = import_capture("site.pcap", &bytes, 420).unwrap();
        assert_eq!(r.format, "pcap");
        assert_eq!(r.packet_count, 4);
        assert_eq!(r.frames.len(), 4);
        assert!(r.frames[0].summary.contains("Who-Is"), "{}", r.frames[0].summary);
        assert!(r.frames[1].summary.contains("I-Am instance 2101"), "{}", r.frames[1].summary);
        assert!(r.frames[2].error && r.frames[2].summary.contains("exception 02"));
        assert!(r.frames[3].summary.contains("192.168.1.21 is-at"));
        assert_eq!(r.frames[0].ts_utc_ms, 1_767_000_000_500);
        assert_eq!(r.frames[0].source, "import");
        assert_eq!(r.frames[0].utc_offset_min, 420);
    }

    #[test]
    fn import_pcapng_user0_roundtrip() {
        // Our own serial pcapng export must re-import with protocol/summary.
        let frame = FrameRecord {
            id: "s1".into(),
            ts_utc_ms: 1_767_000_000_000,
            utc_offset_min: 420,
            source: "serial".into(),
            protocol: "Modbus RTU".into(),
            filter: "modbus".into(),
            summary: "Slave 5 CRC error".into(),
            error: true,
            group_key: "rtu-crc-5".into(),
            decode: String::new(),
            hex: String::new(),
            explain: String::new(),
            raw: vec![0x05, 0x03, 0x02, 0x00, 0x00],
        };
        let bytes = build_pcapng(&[frame], "SIMULATOR");
        let r = import_capture("serial.pcapng", &bytes, 420).unwrap();
        assert_eq!(r.format, "pcapng");
        assert_eq!(r.frames.len(), 1);
        assert_eq!(r.frames[0].protocol, "Modbus RTU");
        assert!(r.frames[0].summary.contains("CRC error"));
        assert!(r.frames[0].error);
        assert_eq!(r.frames[0].ts_utc_ms, 1_767_000_000_000);
    }

    #[test]
    fn import_rejects_garbage_and_oversize() {
        assert!(import_capture("x.pcap", b"hello world, not a capture", 0).is_err());
        assert!(import_capture("x.pcap", &[], 0).is_err());
        let big = vec![0u8; MAX_IMPORT_BYTES + 1];
        let err = import_capture("big.pcap", &big, 0).unwrap_err();
        assert!(err.contains("import limit"), "{err}");
    }
}
