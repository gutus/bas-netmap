//! Slice 3: serial capture + frames.
//!
//! Port enumeration, listen-only passive capture (never transmits),
//! active-read polling (Modbus FC3/4 + BACnet MS/TP Who-Is only — no
//! write functions exist in this module), Modbus RTU / BACnet MS/TP /
//! raw decoders with plain-language explanations, virtual serial bus
//! simulator feeding the same pipeline, serial health/advisor from
//! evidence, and a basic pcapng writer (LINKTYPE_USER0) for Wireshark.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------- ports

#[derive(Serialize, Clone, Debug)]
pub struct SerialPortInfo {
    pub name: String,
    pub kind: String, // usb | pci | bluetooth | unknown
    pub vid: Option<String>,
    pub pid: Option<String>,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub serial_number: Option<String>,
    pub adapter_guess: String, // RS485 | RS232 | unknown
    pub label: String,
}

/// Guess adapter type from USB ids / product strings. Honest heuristic:
/// known RS-485 chipsets and product names only, otherwise "unknown".
pub fn adapter_guess(vid: Option<u16>, product: Option<&str>, manufacturer: Option<&str>) -> String {
    let text = format!(
        "{} {}",
        product.unwrap_or(""),
        manufacturer.unwrap_or("")
    )
    .to_lowercase();
    if text.contains("rs485") || text.contains("rs-485") || text.contains("485") {
        return "RS485".into();
    }
    if text.contains("rs232") || text.contains("rs-232") || text.contains("232") {
        return "RS232".into();
    }
    // Common USB-serial VIDs: FTDI 0403, Silicon Labs 10C4, Prolific 067B,
    // CH340 1A86 — chip alone does not prove 485 vs 232 wiring.
    let _ = vid;
    "unknown".into()
}

pub fn list_serial_ports() -> Vec<SerialPortInfo> {
    let mut out = Vec::new();
    if let Ok(ports) = serialport::available_ports() {
        for p in ports {
            let (kind, vid, pid, manufacturer, product, serial_number) = match &p.port_type {
                serialport::SerialPortType::UsbPort(info) => (
                    "usb",
                    Some(format!("{:04X}", info.vid)),
                    Some(format!("{:04X}", info.pid)),
                    info.manufacturer.clone(),
                    info.product.clone(),
                    info.serial_number.clone(),
                ),
                serialport::SerialPortType::PciPort => {
                    ("pci", None, None, None, None, None)
                }
                serialport::SerialPortType::BluetoothPort => {
                    ("bluetooth", None, None, None, None, None)
                }
                serialport::SerialPortType::Unknown => {
                    ("unknown", None, None, None, None, None)
                }
            };
            let vid_num = vid.as_deref().and_then(|v| u16::from_str_radix(v, 16).ok());
            let guess = adapter_guess(vid_num, product.as_deref(), manufacturer.as_deref());
            let mut label = p.port_name.clone();
            if let Some(prod) = &product {
                label.push_str(&format!(" — {prod}"));
            } else if kind == "usb" {
                label.push_str(" — USB serial");
            }
            if guess != "unknown" {
                label.push_str(&format!(" · {guess}"));
            }
            if let (Some(v), Some(pid_s)) = (&vid, &pid) {
                label.push_str(&format!(" · VID:PID {v}:{pid_s}"));
            }
            out.push(SerialPortInfo {
                name: p.port_name,
                kind: kind.into(),
                vid,
                pid,
                manufacturer,
                product,
                serial_number,
                adapter_guess: guess,
                label,
            });
        }
    }
    // macOS enumerates cu.* and tty.* for one device; keep callout (cu.)
    // only so the picker shows one entry per adapter.
    #[cfg(target_os = "macos")]
    {
        let has_cu: Vec<String> = out
            .iter()
            .filter(|p| p.name.contains("/cu."))
            .map(|p| p.name.replace("/cu.", "/tty."))
            .collect();
        out.retain(|p| !has_cu.contains(&p.name));
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

// ---------------------------------------------------------------- frames

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct FrameRecord {
    pub id: String,
    pub ts_utc_ms: i64,
    pub utc_offset_min: i32,
    pub source: String, // serial | ip | simulator
    pub protocol: String,
    pub filter: String, // bacnet | modbus | mstp | unknown
    pub summary: String,
    pub error: bool,
    pub group_key: String,
    pub decode: String,
    pub hex: String,
    pub explain: String,
    #[serde(skip)]
    pub raw: Vec<u8>,
}

pub fn hex_string(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn now_utc_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------- CRCs

/// Modbus CRC-16 (poly 0xA001 reflected, init 0xFFFF).
pub fn modbus_crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &b in data {
        crc ^= b as u16;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xA001
            } else {
                crc >> 1
            };
        }
    }
    crc
}

/// BACnet MS/TP header CRC-8 (poly x^8+x^7+1 reflected 0x81, init 0xFF,
/// ones-complement transmitted). Vector: [05 10 00 00 06] -> 0xE8.
pub fn mstp_header_crc(data: &[u8]) -> u8 {
    let mut crc: u8 = 0xFF;
    for &b in data {
        crc ^= b;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0x81 } else { crc >> 1 };
        }
    }
    !crc
}

/// BACnet MS/TP data CRC-16 (CCITT poly reflected 0x8408, init 0xFFFF,
/// ones-complement, low octet first).
/// Vector: 01 03 01 04 01 01 -> 0x99E3 (sent E3 99).
pub fn mstp_data_crc(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &b in data {
        crc ^= b as u16;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x8408
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

// ---------------------------------------------------------------- decode

#[derive(Clone, Debug)]
pub struct Decoded {
    pub protocol: String,
    pub filter: String,
    pub summary: String,
    pub error: bool,
    pub group_key: String,
    pub decode: String,
    pub explain: String,
    pub device_key: Option<String>,
    pub device_label: Option<String>,
}

fn exception_name(code: u8) -> &'static str {
    match code {
        1 => "Illegal Function",
        2 => "Illegal Data Address",
        3 => "Illegal Data Value",
        4 => "Slave Device Failure",
        5 => "Acknowledge",
        6 => "Slave Device Busy",
        8 => "Memory Parity Error",
        10 => "Gateway Path Unavailable",
        11 => "Gateway Target No Response",
        _ => "Unknown exception",
    }
}

fn fc_name(fc: u8) -> &'static str {
    match fc {
        1 => "Read Coils",
        2 => "Read Discrete Inputs",
        3 => "Read Holding Registers",
        4 => "Read Input Registers",
        5 => "Write Single Coil",
        6 => "Write Single Register",
        15 => "Write Multiple Coils",
        16 => "Write Multiple Registers",
        17 => "Report Slave ID",
        43 => "Read Device Identification",
        _ => "Function",
    }
}

pub fn decode_modbus_rtu(bytes: &[u8]) -> Option<Decoded> {
    if bytes.len() < 4 {
        return None;
    }
    let slave = bytes[0];
    let fc = bytes[1];
    let crc_wire = u16::from_le_bytes([bytes[bytes.len() - 2], bytes[bytes.len() - 1]]);
    let crc_ok = modbus_crc16(&bytes[..bytes.len() - 2]) == crc_wire;
    let dev = Some(format!("rtu-{slave}"));
    let label = Some(format!("Slave {slave}"));
    if !crc_ok {
        return Some(Decoded {
            protocol: "Modbus RTU".into(),
            filter: "modbus".into(),
            summary: format!("Slave {slave} CRC error"),
            error: true,
            group_key: format!("rtu-crc-{slave}"),
            decode: format!(
                "Slave {slave} · FC{fc:02} {} · CRC mismatch (wire {crc_wire:04X}) · frame discarded",
                fc_name(fc & 0x7F)
            ),
            explain: "What happened: a reply arrived corrupted. What it means: termination, stubs, shielding, baud mismatch, or noise from VFD power cables. What to check: 120Ω termination both ends, short stubs, shield grounded one end only, separate RS-485 from power cables.".into(),
            device_key: dev,
            device_label: label,
        });
    }
    if fc & 0x80 != 0 && bytes.len() >= 5 {
        let code = bytes[2];
        return Some(Decoded {
            protocol: "Modbus RTU".into(),
            filter: "modbus".into(),
            summary: format!("Slave {slave} exception {code:02} {}", exception_name(code)),
            error: true,
            group_key: format!("rtu-exc-{slave}-{code}"),
            decode: format!(
                "Slave {slave} · FC{:02} {} · exception {code:02} {} · CRC OK",
                fc & 0x7F,
                fc_name(fc & 0x7F),
                exception_name(code)
            ),
            explain: "What happened: the slave rejected the request. What it means: register address/function not supported by this device (check map offset 40001 vs 0-based). What to check: vendor register map, starting address, quantity, writable flag.".into(),
            device_key: dev,
            device_label: label,
        });
    }
    // Response to FC3/4: slave fc bytecount data... crc
    if (fc == 3 || fc == 4) && bytes.len() >= 5 && bytes[2] as usize == bytes.len() - 5 && bytes[2] % 2 == 0 {
        let regs: Vec<u16> = bytes[3..bytes.len() - 2]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return Some(Decoded {
            protocol: "Modbus RTU".into(),
            filter: "modbus".into(),
            summary: format!("Slave {slave} response · {} register(s): {}", regs.len(), regs.iter().map(|r| r.to_string()).collect::<Vec<_>>().join(", ")),
            error: false,
            group_key: format!("rtu-resp-{slave}"),
            decode: format!("Slave {slave} · FC{fc:02} {} response · registers [{}] · CRC OK", fc_name(fc), regs.iter().map(|r| r.to_string()).collect::<Vec<_>>().join(", ")),
            explain: "What happened: slave answered a read. What it means: bus, baud and slave healthy. What to check: nothing.".into(),
            device_key: dev,
            device_label: label,
        });
    }
    // Request FC3/4: slave fc addr qty crc (8 bytes)
    if (fc == 3 || fc == 4) && bytes.len() == 8 {
        let addr = u16::from_be_bytes([bytes[2], bytes[3]]);
        let qty = u16::from_be_bytes([bytes[4], bytes[5]]);
        return Some(Decoded {
            protocol: "Modbus RTU".into(),
            filter: "modbus".into(),
            summary: format!("Poll Slave {slave} · FC{fc:02} @{addr} ×{qty}"),
            error: false,
            group_key: format!("rtu-poll-{slave}"),
            decode: format!("Slave {slave} · FC{fc:02} {} request · start {addr} ({}), quantity {qty} · CRC OK", fc_name(fc), addr + 40001),
            explain: "What happened: master polled registers (read-only). What it means: normal polling traffic. What to check: a response should follow within the timeout.".into(),
            device_key: dev,
            device_label: label,
        });
    }
    Some(Decoded {
        protocol: "Modbus RTU".into(),
        filter: "modbus".into(),
        summary: format!("Slave {slave} FC{fc:02} {}", fc_name(fc)),
        error: false,
        group_key: format!("rtu-fc-{slave}-{fc}"),
        decode: format!("Slave {slave} · FC{fc:02} {} · {} bytes · CRC OK", fc_name(fc), bytes.len()),
        explain: "What happened: valid Modbus RTU frame. What it means: device communicating. What to check: nothing unless values look wrong.".into(),
        device_key: dev,
        device_label: label,
    })
}

pub fn mstp_frame_type_name(t: u8) -> &'static str {
    match t {
        0 => "Token",
        1 => "Poll For Master",
        2 => "Reply To Poll For Master",
        3 => "Test Request",
        4 => "Test Response",
        5 => "BACnet Data Expecting Reply",
        6 => "BACnet Data Not Expecting Reply",
        7 => "Reply Postponed",
        _ => "Proprietary/Reserved",
    }
}

pub fn build_mstp_frame(frame_type: u8, dst: u8, src: u8, data: &[u8]) -> Vec<u8> {
    let mut f = vec![0x55, 0xFF, frame_type, dst, src];
    f.extend_from_slice(&(data.len() as u16).to_be_bytes());
    let hcrc = mstp_header_crc(&f[2..7]);
    f.push(hcrc);
    if !data.is_empty() {
        f.extend_from_slice(data);
        f.extend_from_slice(&mstp_data_crc(data).to_le_bytes());
    }
    f
}

/// BACnet Who-Is APDU (unconfirmed, service 8) wrapped in MS/TP data frame.
pub fn build_mstp_who_is(src_mac: u8) -> Vec<u8> {
    // NPDU: version 1, control 0x20 (expecting reply? no—network layer) ;
    // APDU unconfirmed Who-Is: 0x10 0x08.
    let npdu_apdu = [0x01u8, 0x00, 0x10, 0x08];
    build_mstp_frame(6, 0xFF, src_mac, &npdu_apdu)
}

pub fn decode_mstp(bytes: &[u8]) -> Option<Decoded> {
    if bytes.len() < 8 || bytes[0] != 0x55 || bytes[1] != 0xFF {
        return None;
    }
    let frame_type = bytes[2];
    let dst = bytes[3];
    let src = bytes[4];
    let len = u16::from_be_bytes([bytes[5], bytes[6]]) as usize;
    let header_ok = mstp_header_crc(&bytes[2..7]) == bytes[7];
    let dev = Some(format!("mstp-{src}"));
    let label = Some(format!("MS/TP MAC {src}"));
    if !header_ok {
        return Some(Decoded {
            protocol: "BACnet MS/TP".into(),
            filter: "mstp".into(),
            summary: format!("MS/TP header CRC error (src MAC {src})"),
            error: true,
            group_key: format!("mstp-hcrc-{src}"),
            decode: format!("Preamble 55 FF · type {frame_type} · dst {dst} · src {src} · len {len} · header CRC mismatch"),
            explain: "What happened: MS/TP header corrupted. What it means: noise, baud mismatch, or two masters transmitting together. What to check: baud (9600/19200/38400/76800), termination, duplicate MAC addresses.".into(),
            device_key: dev,
            device_label: label,
        });
    }
    let data = if len > 0 && bytes.len() >= 8 + len + 2 {
        &bytes[8..8 + len]
    } else {
        &[][..]
    };
    let data_crc_ok = len == 0
        || (bytes.len() >= 8 + len + 2
            && mstp_data_crc(data)
                == u16::from_le_bytes([bytes[8 + len], bytes[8 + len + 1]]));
    // Who-Is / I-Am inside NPDU+APDU
    let mut service = String::new();
    if data.len() >= 4 && data[0] == 0x01 {
        let apdu = &data[2..];
        if apdu.len() >= 2 && apdu[0] & 0xF0 == 0x10 {
            service = match apdu[1] {
                8 => " · Who-Is".into(),
                0 => " · I-Am".into(),
                s => format!(" · unconfirmed service {s}"),
            };
        }
    }
    let summary = format!(
        "{} · MAC {src} → {}{}",
        mstp_frame_type_name(frame_type),
        if dst == 0xFF { "broadcast".into() } else { dst.to_string() },
        service
    );
    Some(Decoded {
        protocol: "BACnet MS/TP".into(),
        filter: "mstp".into(),
        summary,
        error: !data_crc_ok,
        group_key: format!("mstp-{frame_type}-{src}-{}", if data_crc_ok { "ok" } else { "dcrc" }),
        decode: format!(
            "Type {frame_type} {} · dst MAC {dst} · src MAC {src} · data {len} bytes · header CRC OK · data CRC {}",
            mstp_frame_type_name(frame_type),
            if len == 0 { "n/a" } else if data_crc_ok { "OK" } else { "MISMATCH" }
        ),
        explain: if !data_crc_ok {
            "What happened: MS/TP data corrupted. What it means: noise/termination/shielding. What to check: 120Ω both ends, shield one end, cable separation from power.".into()
        } else if frame_type == 0 {
            "What happened: token passed to next master. What it means: trunk rotating normally. What to check: token rotation time if load rises; a missing MAC causes Poll For Master retries.".into()
        } else {
            "What happened: valid MS/TP frame. What it means: device communicating on the trunk. What to check: nothing unless replies are missing.".into()
        },
        device_key: dev,
        device_label: label,
    })
}

pub fn decode_raw(bytes: &[u8]) -> Decoded {
    let ascii: String = bytes
        .iter()
        .map(|&b| if (0x20..0x7F).contains(&b) { b as char } else { '·' })
        .collect();
    Decoded {
        protocol: "Raw / Unknown".into(),
        filter: "unknown".into(),
        summary: format!("{} bytes · {}", bytes.len(), ascii.chars().take(40).collect::<String>()),
        error: false,
        group_key: "raw".into(),
        decode: format!("Raw hex/ASCII · {} bytes · ASCII: {}", bytes.len(), ascii),
        explain: "What happened: bytes that are not Modbus RTU or BACnet MS/TP. What it means: wrong baud/parity, another protocol, or noise. What to check: baud/parity settings first — garbage at wrong baud is the most common cause.".into(),
        device_key: None,
        device_label: None,
    }
}

/// Auto-detect: MS/TP preamble wins, then Modbus RTU shape, else raw.
pub fn decode_frame(bytes: &[u8], protocol: &str) -> Decoded {
    match protocol {
        "modbus" => decode_modbus_rtu(bytes).unwrap_or_else(|| decode_raw(bytes)),
        "mstp" => decode_mstp(bytes).unwrap_or_else(|| decode_raw(bytes)),
        "raw" => decode_raw(bytes),
        _ => {
            if bytes.len() >= 2 && bytes[0] == 0x55 && bytes[1] == 0xFF {
                if let Some(d) = decode_mstp(bytes) {
                    return d;
                }
            }
            // Modbus RTU plausible: slave 0..=247, known FC, CRC ok or
            // exception/response shape.
            if bytes.len() >= 4 && bytes[0] <= 247 {
                let fc = bytes[1] & 0x7F;
                if [1, 2, 3, 4, 5, 6, 15, 16, 17, 43].contains(&fc) {
                    if let Some(d) = decode_modbus_rtu(bytes) {
                        return d;
                    }
                }
            }
            decode_raw(bytes)
        }
    }
}

// ---------------------------------------------------------------- framing

/// Inter-frame gap framer. Modbus RTU t3.5 = 3.5 character times
/// (fixed 1.75 ms above 19200 baud per spec).
pub fn gap_ms(baud: u32, bits_per_char: u32) -> f64 {
    if baud > 19200 {
        1.75
    } else {
        3.5 * bits_per_char as f64 * 1000.0 / baud.max(1) as f64
    }
}

pub struct Framer {
    buf: Vec<u8>,
    last_ms: Option<f64>,
    gap: f64,
}

impl Framer {
    pub fn new(baud: u32, bits_per_char: u32) -> Self {
        Self { buf: Vec::new(), last_ms: None, gap: gap_ms(baud, bits_per_char) }
    }
    /// Push bytes received at `now_ms` (monotonic). Returns completed
    /// frames flushed by the gap before this chunk.
    pub fn push(&mut self, bytes: &[u8], now_ms: f64) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if let Some(last) = self.last_ms {
            if now_ms - last >= self.gap && !self.buf.is_empty() {
                out.push(std::mem::take(&mut self.buf));
            }
        }
        self.buf.extend_from_slice(bytes);
        self.last_ms = Some(now_ms);
        // MS/TP frames are length-delimited: flush complete ones eagerly.
        loop {
            if self.buf.len() >= 8 && self.buf[0] == 0x55 && self.buf[1] == 0xFF {
                let len = u16::from_be_bytes([self.buf[5], self.buf[6]]) as usize;
                let total = 8 + len + if len > 0 { 2 } else { 0 };
                if self.buf.len() >= total {
                    out.push(self.buf.drain(..total).collect());
                    continue;
                }
            }
            break;
        }
        out
    }
    pub fn flush_if_idle(&mut self, now_ms: f64) -> Vec<Vec<u8>> {
        if let Some(last) = self.last_ms {
            if now_ms - last >= self.gap && !self.buf.is_empty() {
                return vec![std::mem::take(&mut self.buf)];
            }
        }
        Vec::new()
    }
}

// ---------------------------------------------------------------- stats

#[derive(Serialize, Clone, Debug)]
pub struct SerialDevice {
    pub key: String,
    pub name: String,
    pub protocol: String,
    pub health: u32,
    pub frames: u32,
    pub errors: u32,
    pub silent: bool,
    pub detail: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct Deduction {
    pub label: String,
    pub points: u32,
    pub evidence: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct AdvisorItem {
    pub priority: String,
    pub text: String,
    pub gain: u32,
}

#[derive(Serialize, Clone, Debug)]
pub struct CaptureStats {
    pub running: bool,
    pub label: String,
    pub frames: u32,
    pub errors: u32,
    pub bus_load_percent: f64,
    pub score: u32,
    pub deductions: Vec<Deduction>,
    pub advisor: Vec<AdvisorItem>,
    pub devices: Vec<SerialDevice>,
    pub duration_s: f64,
}

pub fn bus_load_percent(total_bytes: u64, baud: u32, bits_per_char: u32, duration_s: f64) -> f64 {
    if duration_s <= 0.0 || baud == 0 {
        return 0.0;
    }
    let capacity_bits = baud as f64 * duration_s;
    let used_bits = total_bytes as f64 * bits_per_char as f64;
    (used_bits / capacity_bits * 100.0).min(100.0)
}

struct DeviceAgg {
    protocol: String,
    frames: u32,
    errors: u32,
    timeouts: u32,
    crc: u32,
    exceptions: u32,
    responses: u32,
}

pub fn compute_stats(
    frames: &[FrameRecord],
    running: bool,
    label: &str,
    baud: u32,
    bits_per_char: u32,
    duration_s: f64,
    expected_slaves: &[u8],
) -> CaptureStats {
    let total_bytes: u64 = frames.iter().map(|f| f.raw.len() as u64).sum();
    let load = bus_load_percent(total_bytes, baud, bits_per_char, duration_s);
    let errors = frames.iter().filter(|f| f.error).count() as u32;

    let mut agg: BTreeMap<String, DeviceAgg> = BTreeMap::new();
    for f in frames {
        // device key recovered from group_key prefix patterns
        let key = device_key_of(f);
        if let Some(key) = key {
            let e = agg.entry(key.clone()).or_insert(DeviceAgg {
                protocol: f.protocol.clone(),
                frames: 0,
                errors: 0,
                timeouts: 0,
                crc: 0,
                exceptions: 0,
                responses: 0,
            });
            e.frames += 1;
            if f.error {
                e.errors += 1;
            }
            if f.group_key.contains("timeout") {
                e.timeouts += 1;
            }
            if f.group_key.contains("crc") || f.group_key.contains("dcrc") || f.group_key.contains("hcrc") {
                e.crc += 1;
            }
            if f.group_key.contains("-exc-") {
                e.exceptions += 1;
            }
            if f.group_key.contains("-resp-") || f.summary.contains(" response ·") {
                e.responses += 1;
            }
        }
    }
    // Expected slaves never seen responding = silent.
    for &s in expected_slaves {
        let key = format!("rtu-{s}");
        let seen_resp = agg.get(&key).map(|a| a.responses > 0).unwrap_or(false);
        let polled = agg.get(&key).map(|a| a.frames > 0).unwrap_or(false);
        if polled && !seen_resp {
            if let Some(a) = agg.get_mut(&key) {
                a.timeouts = a.timeouts.max(1);
            }
        }
    }

    let mut devices = Vec::new();
    let mut deductions = Vec::new();
    let mut advisor = Vec::new();
    for (key, a) in &agg {
        let silent = a.timeouts > 0 && a.responses == 0;
        let mut health: i32 = 100;
        if silent {
            health = 0;
        } else {
            health -= (a.crc as i32 * 12).min(48);
            health -= (a.exceptions as i32 * 8).min(32);
            health -= (a.timeouts as i32 * 6).min(30);
        }
        let name = pretty_device_name(key);
        devices.push(SerialDevice {
            key: key.clone(),
            name: name.clone(),
            protocol: a.protocol.clone(),
            health: health.max(0) as u32,
            frames: a.frames,
            errors: a.errors,
            silent,
            detail: format!(
                "{} · {} frames · {} errors{}",
                a.protocol,
                a.frames,
                a.errors,
                if silent { " · SILENT — no response" } else { "" }
            ),
        });
        if silent {
            deductions.push(Deduction {
                label: format!("{name} silent"),
                points: 14,
                evidence: format!("{} timeout(s), 0 responses", a.timeouts),
            });
            advisor.push(AdvisorItem {
                priority: "CRITICAL".into(),
                text: format!("{name} not responding — power → slave ID/MAC → baud/parity → A/B polarity → test alone."),
                gain: 14,
            });
        }
        if a.crc > 0 {
            let pts = (4 + a.crc).min(12);
            deductions.push(Deduction {
                label: format!("CRC errors {name}"),
                points: pts,
                evidence: format!("{} corrupted frame(s)", a.crc),
            });
            advisor.push(AdvisorItem {
                priority: "CRITICAL".into(),
                text: format!("CRC errors {name} — 120Ω termination both ends, short stubs, shield grounded one end, separate RS-485 from VFD power cables."),
                gain: pts,
            });
        }
        if a.exceptions > 0 {
            let pts = (2 + a.exceptions).min(8);
            deductions.push(Deduction {
                label: format!("Exceptions {name}"),
                points: pts,
                evidence: format!("{} exception response(s)", a.exceptions),
            });
            advisor.push(AdvisorItem {
                priority: "HIGH".into(),
                text: format!("Exceptions {name} — verify register map/offset (40001 vs 0-based) and function support."),
                gain: pts,
            });
        }
    }
    if load > 50.0 {
        let pts = if load > 75.0 { 8 } else { 4 };
        deductions.push(Deduction {
            label: "RS-485 bus load high".into(),
            points: pts,
            evidence: format!("{load:.0}% of {baud} baud"),
        });
        advisor.push(AdvisorItem {
            priority: "MEDIUM".into(),
            text: format!("Reduce RS-485 load {load:.0}% — longer poll interval, fewer registers per poll, or split the bus."),
            gain: pts,
        });
    }
    deductions.sort_by(|a, b| b.points.cmp(&a.points));
    let score = 100u32.saturating_sub(deductions.iter().map(|d| d.points).sum());
    CaptureStats {
        running,
        label: label.into(),
        frames: frames.len() as u32,
        errors,
        bus_load_percent: (load * 10.0).round() / 10.0,
        score,
        deductions,
        advisor,
        devices,
        duration_s,
    }
}

fn device_key_of(f: &FrameRecord) -> Option<String> {
    // group keys: rtu-{kind}-{slave}..., mstp-{type}-{src}-...
    let parts: Vec<&str> = f.group_key.split('-').collect();
    if parts.len() >= 3 && parts[0] == "rtu" {
        // rtu-timeout-9 / rtu-crc-5 / rtu-resp-1 / rtu-poll-1 / rtu-exc-2-2
        if let Ok(n) = parts[2].parse::<u8>() {
            return Some(format!("rtu-{n}"));
        }
    }
    if parts.len() >= 3 && parts[0] == "mstp" {
        if let Ok(n) = parts[2].parse::<u8>() {
            return Some(format!("mstp-{n}"));
        }
    }
    None
}

fn pretty_device_name(key: &str) -> String {
    if let Some(n) = key.strip_prefix("rtu-") {
        format!("Slave {n}")
    } else if let Some(n) = key.strip_prefix("mstp-") {
        format!("MS/TP MAC {n}")
    } else {
        key.to_string()
    }
}

// ---------------------------------------------------------------- simulator

#[derive(Deserialize, Clone, Debug)]
pub struct CaptureConfig {
    pub source: String, // "simulator" or port name
    pub protocol: String, // auto | modbus | mstp | raw
    pub baud: u32,
    pub format: String, // 8N1 etc
    pub range: String,  // "1–32"
    pub mode: String,   // listen-only | active-read
    pub utc_offset_min: i32,
    pub faults: Vec<String>, // silentSlave crc vfdException unknown
}

pub fn parse_format(format: &str) -> (u8, char, u8) {
    let c: Vec<char> = format.chars().collect();
    if c.len() == 3 {
        (
            c[0].to_digit(10).unwrap_or(8) as u8,
            c[1],
            c[2].to_digit(10).unwrap_or(1) as u8,
        )
    } else {
        (8, 'N', 1)
    }
}

pub fn bits_per_char(format: &str) -> u32 {
    let (data, parity, stop) = parse_format(format);
    1 + data as u32 + if parity == 'N' { 0 } else { 1 } + stop as u32
}

pub fn parse_range(range: &str) -> Vec<u8> {
    let norm = range.replace('–', "-").replace(' ', "");
    if let Some((a, b)) = norm.split_once('-') {
        if let (Ok(a), Ok(b)) = (a.parse::<u8>(), b.parse::<u8>()) {
            if a <= b {
                return (a..=b).collect();
            }
        }
    }
    norm.parse::<u8>().map(|v| vec![v]).unwrap_or_else(|_| (1..=32).collect())
}

pub fn modbus_read_request(slave: u8, fc: u8, addr: u16, qty: u16) -> Vec<u8> {
    assert!(fc == 3 || fc == 4, "active-read only: FC3/FC4");
    let mut f = vec![slave, fc];
    f.extend_from_slice(&addr.to_be_bytes());
    f.extend_from_slice(&qty.to_be_bytes());
    f.extend_from_slice(&modbus_crc16(&f).to_le_bytes());
    f
}

fn modbus_response(slave: u8, fc: u8, regs: &[u16]) -> Vec<u8> {
    let mut f = vec![slave, fc, (regs.len() * 2) as u8];
    for r in regs {
        f.extend_from_slice(&r.to_be_bytes());
    }
    f.extend_from_slice(&modbus_crc16(&f).to_le_bytes());
    f
}

fn modbus_exception(slave: u8, fc: u8, code: u8) -> Vec<u8> {
    let mut f = vec![slave, fc | 0x80, code];
    f.extend_from_slice(&modbus_crc16(&f).to_le_bytes());
    f
}

/// One simulator cycle: raw wire frames (plus timeout marker frames)
/// fed through the same decoder as real capture. `cycle` varies values.
pub fn simulator_cycle(config: &CaptureConfig, cycle: u64) -> Vec<(Vec<u8>, Option<String>)> {
    let faults = &config.faults;
    let has = |k: &str| faults.iter().any(|f| f == k);
    let mut out: Vec<(Vec<u8>, Option<String>)> = Vec::new();
    if config.protocol == "mstp" {
        out.push((build_mstp_frame(0, 13, 12, &[]), None)); // token 12->13
        if cycle % 3 == 0 {
            out.push((build_mstp_who_is(12), None));
            // I-Am from MAC 13: NPDU + unconfirmed I-Am (service 0)
            let iam = [0x01u8, 0x00, 0x10, 0x00, 0xC4, 0x02, 0x00, 0x08, 0x3D, 0x22, 0x05, 0xC4, 0x21, 0x00];
            out.push((build_mstp_frame(6, 0xFF, 13, &iam), None));
        }
        if has("crc") && cycle % 4 == 1 {
            let mut bad = build_mstp_frame(6, 0xFF, 14, &[0x01, 0x00, 0x10, 0x08]);
            let n = bad.len();
            bad[n - 1] ^= 0xFF; // corrupt data CRC
            out.push((bad, None));
        }
        return out;
    }
    if config.protocol == "raw" {
        out.push((format!("$SIM,AHU1,SAT,{:.1}\r\n", 12.5 + (cycle % 5) as f64 * 0.1).into_bytes(), None));
        return out;
    }
    // Modbus RTU virtual bus: master polls meter S1, VFD S2, chiller S5, S9.
    let volts = 2300 + (cycle % 7) as u16;
    out.push((modbus_read_request(1, 3, 100, 2), None));
    out.push((modbus_response(1, 3, &[volts, 126]), None));
    out.push((modbus_read_request(2, 3, 100, 2), None));
    if has("vfdException") {
        out.push((modbus_exception(2, 3, 2), None));
    } else {
        out.push((modbus_response(2, 3, &[1450, 60]), None));
    }
    out.push((modbus_read_request(5, 3, 100, 2), None));
    if has("crc") {
        let mut bad = modbus_response(5, 3, &[72, 180]);
        let n = bad.len();
        bad[n - 3] ^= 0x40; // corrupt data -> CRC mismatch
        out.push((bad, None));
    } else {
        out.push((modbus_response(5, 3, &[72, 180]), None));
    }
    out.push((modbus_read_request(9, 3, 100, 2), None));
    if has("silentSlave") {
        out.push((
            modbus_read_request(9, 3, 100, 2),
            Some("timeout".into()),
        ));
    } else {
        out.push((modbus_response(9, 3, &[210, 45]), None));
    }
    out
}

pub fn make_frame(
    id: u64,
    bytes: Vec<u8>,
    marker: Option<&str>,
    config: &CaptureConfig,
    source: &str,
) -> FrameRecord {
    let mut d = decode_frame(&bytes, &config.protocol);
    if marker == Some("timeout") {
        let slave = bytes.first().copied().unwrap_or(0);
        d = Decoded {
            protocol: "Modbus RTU".into(),
            filter: "modbus".into(),
            summary: format!("Slave {slave} timeout — no response"),
            error: true,
            group_key: format!("rtu-timeout-{slave}"),
            decode: format!("Slave {slave} · FC03 request · no response within timeout"),
            explain: "What happened: requests get no reply. What it means: device off, wrong slave ID/baud/parity, or A/B swapped. What to check: power → slave ID → baud/parity → A/B polarity → test alone on a short cable.".into(),
            device_key: Some(format!("rtu-{slave}")),
            device_label: Some(format!("Slave {slave}")),
        };
    }
    FrameRecord {
        id: format!("cap-{id}"),
        ts_utc_ms: now_utc_ms(),
        utc_offset_min: config.utc_offset_min,
        source: source.into(),
        protocol: d.protocol,
        filter: d.filter,
        summary: d.summary,
        error: d.error,
        group_key: d.group_key,
        decode: d.decode,
        hex: hex_string(&bytes),
        explain: d.explain,
        raw: bytes,
    }
}

// ---------------------------------------------------------------- capture engine

pub struct CaptureHandle {
    pub stop: Arc<AtomicBool>,
    pub frames: Arc<Mutex<Vec<FrameRecord>>>,
    pub started: Instant,
    pub config: CaptureConfig,
    pub label: String,
}

pub type FrameSink = Arc<dyn Fn(FrameRecord, CaptureStats) + Send + Sync>;

fn stats_for(handle_frames: &[FrameRecord], config: &CaptureConfig, running: bool, label: &str, started: Instant) -> CaptureStats {
    compute_stats(
        handle_frames,
        running,
        label,
        config.baud,
        bits_per_char(&config.format),
        started.elapsed().as_secs_f64().max(0.1),
        &parse_range(&config.range),
    )
}

pub fn start_capture(config: CaptureConfig, sink: FrameSink) -> Result<CaptureHandle, String> {
    let stop = Arc::new(AtomicBool::new(false));
    let frames: Arc<Mutex<Vec<FrameRecord>>> = Arc::new(Mutex::new(Vec::new()));
    let started = Instant::now();
    let label = if config.source == "simulator" {
        format!(
            "SIMULATOR virtual serial bus · {} · {} baud {} · {}",
            config.protocol, config.baud, config.format, config.mode
        )
    } else {
        format!(
            "{} · {} baud {} · {}",
            config.source, config.baud, config.format, config.mode
        )
    };

    if config.source == "simulator" {
        let stop2 = stop.clone();
        let frames2 = frames.clone();
        let cfg = config.clone();
        let label2 = label.clone();
        std::thread::spawn(move || {
            let mut id = 0u64;
            let mut cycle = 0u64;
            while !stop2.load(Ordering::Relaxed) {
                for (bytes, marker) in simulator_cycle(&cfg, cycle) {
                    if stop2.load(Ordering::Relaxed) {
                        break;
                    }
                    id += 1;
                    let frame = make_frame(id, bytes, marker.as_deref(), &cfg, "simulator");
                    let stats = {
                        let mut g = frames2.lock().unwrap();
                        g.push(frame.clone());
                        if g.len() > 5000 {
                            g.drain(..1000);
                        }
                        stats_for(&g, &cfg, true, &label2, started)
                    };
                    sink(frame, stats);
                    std::thread::sleep(Duration::from_millis(160));
                }
                cycle += 1;
                std::thread::sleep(Duration::from_millis(500));
            }
        });
    } else {
        // Real port. Listen-only: we never write. Active-read: FC3 polls /
        // MS/TP Who-Is only.
        let (data_bits, parity, stop_bits) = parse_format(&config.format);
        let mut port = serialport::new(&config.source, config.baud)
            .data_bits(match data_bits {
                5 => serialport::DataBits::Five,
                6 => serialport::DataBits::Six,
                7 => serialport::DataBits::Seven,
                _ => serialport::DataBits::Eight,
            })
            .parity(match parity {
                'E' => serialport::Parity::Even,
                'O' => serialport::Parity::Odd,
                _ => serialport::Parity::None,
            })
            .stop_bits(if stop_bits == 2 {
                serialport::StopBits::Two
            } else {
                serialport::StopBits::One
            })
            .flow_control(serialport::FlowControl::None)
            .timeout(Duration::from_millis(10))
            .open()
            .map_err(|e| format!("Could not open {}: {e}. Check adapter, permissions (Linux dialout group), and that no other program holds the port.", config.source))?;
        let stop2 = stop.clone();
        let frames2 = frames.clone();
        let cfg = config.clone();
        let label2 = label.clone();
        std::thread::spawn(move || {
            let mut framer = Framer::new(cfg.baud, bits_per_char(&cfg.format));
            let t0 = Instant::now();
            let mut id = 0u64;
            let mut buf = [0u8; 512];
            let slaves = parse_range(&cfg.range);
            let mut poll_idx = 0usize;
            let mut last_poll = Instant::now() - Duration::from_secs(2);
            let mut pending: Option<(u8, Instant)> = None; // active-read timeout tracking
            while !stop2.load(Ordering::Relaxed) {
                match port.read(&mut buf) {
                    Ok(n) if n > 0 => {
                        let now_ms = t0.elapsed().as_secs_f64() * 1000.0;
                        for raw in framer.push(&buf[..n], now_ms) {
                            id += 1;
                            if let Some((slave, _)) = pending {
                                if raw.first() == Some(&slave) {
                                    pending = None;
                                }
                            }
                            let frame = make_frame(id, raw, None, &cfg, "serial");
                            let stats = {
                                let mut g = frames2.lock().unwrap();
                                g.push(frame.clone());
                                if g.len() > 5000 {
                                    g.drain(..1000);
                                }
                                stats_for(&g, &cfg, true, &label2, started)
                            };
                            sink(frame, stats);
                        }
                    }
                    Ok(_) => {}
                    Err(ref e) if e.kind() == std::io::ErrorKind::TimedOut => {}
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                }
                let now_ms = t0.elapsed().as_secs_f64() * 1000.0;
                for raw in framer.flush_if_idle(now_ms) {
                    id += 1;
                    if let Some((slave, _)) = pending {
                        if raw.first() == Some(&slave) {
                            pending = None;
                        }
                    }
                    let frame = make_frame(id, raw, None, &cfg, "serial");
                    let stats = {
                        let mut g = frames2.lock().unwrap();
                        g.push(frame.clone());
                        stats_for(&g, &cfg, true, &label2, started)
                    };
                    sink(frame, stats);
                }
                if cfg.mode == "active-read" {
                    if let Some((slave, sent)) = pending {
                        if sent.elapsed() > Duration::from_millis(800) {
                            id += 1;
                            let frame = make_frame(
                                id,
                                modbus_read_request(slave, 3, 100, 2),
                                Some("timeout"),
                                &cfg,
                                "serial",
                            );
                            let stats = {
                                let mut g = frames2.lock().unwrap();
                                g.push(frame.clone());
                                stats_for(&g, &cfg, true, &label2, started)
                            };
                            sink(frame, stats);
                            pending = None;
                        }
                    }
                    if pending.is_none() && last_poll.elapsed() >= Duration::from_millis(900) {
                        last_poll = Instant::now();
                        if cfg.protocol == "mstp" {
                            let _ = port.write_all(&build_mstp_who_is(0));
                            let _ = port.flush();
                        } else if !slaves.is_empty() {
                            let slave = slaves[poll_idx % slaves.len()];
                            poll_idx += 1;
                            let req = modbus_read_request(slave, 3, 100, 2);
                            if port.write_all(&req).is_ok() {
                                let _ = port.flush();
                                pending = Some((slave, Instant::now()));
                            }
                        }
                    }
                }
            }
        });
    }

    Ok(CaptureHandle {
        stop,
        frames,
        started,
        config,
        label,
    })
}

impl CaptureHandle {
    pub fn stats(&self, running: bool) -> CaptureStats {
        let g = self.frames.lock().unwrap();
        stats_for(&g, &self.config, running, &self.label, self.started)
    }
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}


/// One active-read Modbus RTU poll (FC03/FC04 only — transmits a read
/// request; UI confirms first, listen-only capture never calls this).
pub fn modbus_rtu_read(
    port_name: &str,
    baud: u32,
    format: &str,
    slave: u8,
    function: u8,
    address: u16,
    quantity: u16,
    timeout: Duration,
) -> Result<Vec<u16>, String> {
    if function != 3 && function != 4 {
        return Err("Read-only: only FC03/FC04 allowed".into());
    }
    let (data_bits, parity, stop_bits) = parse_format(format);
    let mut port = serialport::new(port_name, baud)
        .data_bits(match data_bits {
            5 => serialport::DataBits::Five,
            6 => serialport::DataBits::Six,
            7 => serialport::DataBits::Seven,
            _ => serialport::DataBits::Eight,
        })
        .parity(match parity {
            'E' => serialport::Parity::Even,
            'O' => serialport::Parity::Odd,
            _ => serialport::Parity::None,
        })
        .stop_bits(if stop_bits == 2 {
            serialport::StopBits::Two
        } else {
            serialport::StopBits::One
        })
        .flow_control(serialport::FlowControl::None)
        .timeout(Duration::from_millis(20))
        .open()
        .map_err(|e| format!("Could not open {port_name}: {e}"))?;
    let request = modbus_read_request(slave, function, address, quantity);
    port.write_all(&request).map_err(|e| e.to_string())?;
    let _ = port.flush();
    let deadline = Instant::now() + timeout;
    let mut framer = Framer::new(baud, bits_per_char(format));
    let t0 = Instant::now();
    let mut buf = [0u8; 512];
    while Instant::now() < deadline {
        match port.read(&mut buf) {
            Ok(n) if n > 0 => {
                let now_ms = t0.elapsed().as_secs_f64() * 1000.0;
                for raw in framer.push(&buf[..n], now_ms) {
                    if raw.first() == Some(&slave) {
                        return parse_rtu_registers(&raw, function);
                    }
                }
            }
            Ok(_) => {}
            Err(ref e) if e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(e) => return Err(e.to_string()),
        }
        let now_ms = t0.elapsed().as_secs_f64() * 1000.0;
        for raw in framer.flush_if_idle(now_ms) {
            if raw.first() == Some(&slave) {
                return parse_rtu_registers(&raw, function);
            }
        }
    }
    Err(format!("Slave {slave} timeout — no RTU response"))
}

pub fn parse_rtu_registers(frame: &[u8], function: u8) -> Result<Vec<u16>, String> {
    if frame.len() < 5 {
        return Err("RTU frame too short".into());
    }
    let (data, crc_bytes) = frame.split_at(frame.len() - 2);
    let expected = u16::from_le_bytes([crc_bytes[0], crc_bytes[1]]);
    if modbus_crc16(data) != expected {
        return Err("RTU CRC error in response".into());
    }
    if data[1] == function | 0x80 {
        let code = data.get(2).copied().unwrap_or(0);
        return Err(format!("Modbus exception {:02}", code));
    }
    if data[1] != function {
        return Err("Unexpected RTU function in response".into());
    }
    let byte_count = data[2] as usize;
    let mut regs = Vec::new();
    let mut i = 3;
    while i + 1 < 3 + byte_count && i + 1 < data.len() {
        regs.push(u16::from_be_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    Ok(regs)
}

#[cfg(test)]
mod rtu_read_tests {
    use super::*;

    #[test]
    fn parse_rtu_response_and_crc() {
        let frame = modbus_response(1, 3, &[2304, 126]);
        assert_eq!(parse_rtu_registers(&frame, 3).unwrap(), vec![2304, 126]);
        let mut bad = frame.clone();
        bad[3] ^= 0xFF;
        assert!(parse_rtu_registers(&bad, 3).is_err());
        let exc = modbus_exception(2, 3, 2);
        assert!(parse_rtu_registers(&exc, 3).unwrap_err().contains("exception 02"));
    }
}

// ---------------------------------------------------------------- pcapng

/// Basic pcapng: Section Header + Interface Description (LINKTYPE_USER0
/// = 147, serial frames) + Enhanced Packet blocks with timestamps and
/// per-packet comment (protocol + summary). Opens in Wireshark; decode
/// as user DLT. Full evidence bundle arrives Slice 5.
pub fn build_pcapng(frames: &[FrameRecord], interface_name: &str) -> Vec<u8> {
    fn block(out: &mut Vec<u8>, block_type: u32, body: &[u8]) {
        let padded = (body.len() + 3) & !3;
        let total = 12 + padded;
        out.extend_from_slice(&block_type.to_le_bytes());
        out.extend_from_slice(&(total as u32).to_le_bytes());
        out.extend_from_slice(body);
        out.resize(out.len() + (padded - body.len()), 0);
        out.extend_from_slice(&(total as u32).to_le_bytes());
    }
    fn option(code: u16, value: &[u8]) -> Vec<u8> {
        let mut o = Vec::new();
        o.extend_from_slice(&code.to_le_bytes());
        o.extend_from_slice(&(value.len() as u16).to_le_bytes());
        o.extend_from_slice(value);
        while o.len() % 4 != 0 {
            o.push(0);
        }
        o
    }
    let mut out = Vec::new();
    // Section Header Block
    let mut shb = Vec::new();
    shb.extend_from_slice(&0x1A2B3C4Du32.to_le_bytes()); // byte-order magic
    shb.extend_from_slice(&1u16.to_le_bytes()); // major
    shb.extend_from_slice(&0u16.to_le_bytes()); // minor
    shb.extend_from_slice(&(-1i64).to_le_bytes()); // section length unknown
    shb.extend(option(2, b"BAS NetMap serial capture")); // shb_hardware? (comment=1)
    shb.extend(option(1, b"BAS NetMap Slice 3 - serial frames, LINKTYPE_USER0"));
    shb.extend(option(0, &[]));
    block(&mut out, 0x0A0D0D0A, &shb);
    // Interface Description Block
    let mut idb = Vec::new();
    idb.extend_from_slice(&147u16.to_le_bytes()); // LINKTYPE_USER0
    idb.extend_from_slice(&0u16.to_le_bytes()); // reserved
    idb.extend_from_slice(&0u32.to_le_bytes()); // snaplen
    idb.extend(option(2, interface_name.as_bytes())); // if_name
    idb.extend(option(9, &[6u8])); // if_tsresol = 10^-6
    idb.extend(option(0, &[]));
    block(&mut out, 0x00000001, &idb);
    // Enhanced Packet Blocks
    for f in frames {
        let ts_us = (f.ts_utc_ms.max(0) as u64) * 1000;
        let mut epb = Vec::new();
        epb.extend_from_slice(&0u32.to_le_bytes()); // interface id
        epb.extend_from_slice(&((ts_us >> 32) as u32).to_le_bytes());
        epb.extend_from_slice(&(ts_us as u32).to_le_bytes());
        epb.extend_from_slice(&(f.raw.len() as u32).to_le_bytes()); // captured
        epb.extend_from_slice(&(f.raw.len() as u32).to_le_bytes()); // packet len
        epb.extend_from_slice(&f.raw);
        while epb.len() % 4 != 0 {
            epb.push(0);
        }
        let comment = format!("{} | {}", f.protocol, f.summary);
        epb.extend(option(1, comment.as_bytes()));
        epb.extend(option(0, &[]));
        block(&mut out, 0x00000006, &epb);
    }
    out
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(protocol: &str, faults: Vec<&str>) -> CaptureConfig {
        CaptureConfig {
            source: "simulator".into(),
            protocol: protocol.into(),
            baud: 9600,
            format: "8N1".into(),
            range: "1-32".into(),
            mode: "listen-only".into(),
            utc_offset_min: 420,
            faults: faults.into_iter().map(|s| s.into()).collect(),
        }
    }

    #[test]
    fn modbus_crc_known_vector() {
        // 01 03 00 64 00 02 -> CRC 0xD5C5? verify roundtrip + known frame
        let req = modbus_read_request(1, 3, 100, 2);
        assert_eq!(&req[..6], &[1, 3, 0, 100, 0, 2]);
        assert_eq!(modbus_crc16(&req[..6]), u16::from_le_bytes([req[6], req[7]]));
        // CRC of full frame incl CRC = 0
        assert_eq!(modbus_crc16(&req), 0);
    }

    #[test]
    fn rtu_response_decode() {
        let f = modbus_response(1, 3, &[2304, 126]);
        let d = decode_modbus_rtu(&f).unwrap();
        assert!(!d.error);
        assert!(d.summary.contains("2304"));
        assert_eq!(d.group_key, "rtu-resp-1");
    }

    #[test]
    fn rtu_exception_decode() {
        let f = modbus_exception(2, 3, 2);
        let d = decode_modbus_rtu(&f).unwrap();
        assert!(d.error);
        assert!(d.summary.contains("Illegal Data Address"));
    }

    #[test]
    fn rtu_crc_error_decode() {
        let mut f = modbus_response(5, 3, &[72, 180]);
        let n = f.len();
        f[n - 3] ^= 0x40;
        let d = decode_modbus_rtu(&f).unwrap();
        assert!(d.error);
        assert_eq!(d.group_key, "rtu-crc-5");
    }

    #[test]
    fn mstp_crc_vectors() {
        assert_eq!(mstp_header_crc(&[5, 0x10, 0, 0, 6]), 0xE8);
        assert_eq!(mstp_data_crc(&[1, 3, 1, 4, 1, 1]), 0x99E3);
        let frame = [0x55, 0xFF, 0x05, 0x10, 0x00, 0x00, 0x06, 0xE8, 0x01, 0x03, 0x01, 0x04, 0x01, 0x01, 0xE3, 0x99];
        let d = decode_mstp(&frame).unwrap();
        assert!(!d.error, "{}", d.decode);
        assert!(d.summary.contains("MAC 0"));
    }

    #[test]
    fn mstp_token_and_who_is() {
        let token = build_mstp_frame(0, 13, 12, &[]);
        assert_eq!(token.len(), 8);
        let d = decode_mstp(&token).unwrap();
        assert!(d.summary.contains("Token"));
        let who = build_mstp_who_is(12);
        let d = decode_mstp(&who).unwrap();
        assert!(d.summary.contains("Who-Is"), "{}", d.summary);
        assert!(!d.error);
    }

    #[test]
    fn auto_detect_protocols() {
        assert_eq!(decode_frame(&modbus_response(1, 3, &[1]), "auto").filter, "modbus");
        assert_eq!(decode_frame(&build_mstp_frame(0, 13, 12, &[]), "auto").filter, "mstp");
        assert_eq!(decode_frame(b"HELLO\r\n", "auto").filter, "unknown");
    }

    #[test]
    fn framer_gap_splits_rtu() {
        let mut fr = Framer::new(9600, 10);
        let req = modbus_read_request(1, 3, 100, 2);
        assert!(fr.push(&req[..4], 0.0).is_empty());
        assert!(fr.push(&req[4..], 1.0).is_empty());
        // next frame after >t3.5 gap (3.65ms @9600) flushes first
        let resp = modbus_response(1, 3, &[2304]);
        let out = fr.push(&resp, 10.0);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], req);
        let out = fr.flush_if_idle(20.0);
        assert_eq!(out[0], resp);
    }

    #[test]
    fn framer_mstp_length_delimited() {
        let mut fr = Framer::new(38400, 10);
        let token = build_mstp_frame(0, 13, 12, &[]);
        let out = fr.push(&token, 0.0);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], token);
    }

    #[test]
    fn bus_load_math() {
        // 960 bytes * 10 bits = 9600 bits in 1s @9600 = 100%
        assert!((bus_load_percent(960, 9600, 10, 1.0) - 100.0).abs() < 0.01);
        assert!((bus_load_percent(96, 9600, 10, 1.0) - 10.0).abs() < 0.01);
        assert_eq!(bus_load_percent(100, 9600, 10, 0.0), 0.0);
    }

    #[test]
    fn simulator_pipeline_health() {
        let c = cfg("modbus", vec!["silentSlave", "crc", "vfdException"]);
        let mut frames = Vec::new();
        let mut id = 0;
        for cycle in 0..3 {
            for (bytes, marker) in simulator_cycle(&c, cycle) {
                id += 1;
                frames.push(make_frame(id, bytes, marker.as_deref(), &c, "simulator"));
            }
        }
        let stats = compute_stats(&frames, true, "sim", 9600, 10, 10.0, &[1, 2, 5, 9]);
        assert!(stats.errors >= 9, "errors {}", stats.errors);
        let s9 = stats.devices.iter().find(|d| d.key == "rtu-9").unwrap();
        assert!(s9.silent && s9.health == 0);
        let s1 = stats.devices.iter().find(|d| d.key == "rtu-1").unwrap();
        assert_eq!(s1.health, 100);
        assert!(stats.score < 80, "score {}", stats.score);
        assert!(stats.advisor.iter().any(|a| a.priority == "CRITICAL"));
        // no faults -> clean
        let c2 = cfg("modbus", vec![]);
        let mut frames2 = Vec::new();
        let mut id = 0;
        for (bytes, marker) in simulator_cycle(&c2, 0) {
            id += 1;
            frames2.push(make_frame(id, bytes, marker.as_deref(), &c2, "simulator"));
        }
        let stats2 = compute_stats(&frames2, true, "sim", 9600, 10, 10.0, &[1, 2, 5, 9]);
        assert_eq!(stats2.score, 100);
        assert_eq!(stats2.errors, 0);
    }

    #[test]
    fn simulator_mstp_cycle() {
        let c = cfg("mstp", vec!["crc"]);
        let mut frames = Vec::new();
        let mut id = 0;
        for cycle in 0..4 {
            for (bytes, marker) in simulator_cycle(&c, cycle) {
                id += 1;
                frames.push(make_frame(id, bytes, marker.as_deref(), &c, "simulator"));
            }
        }
        assert!(frames.iter().any(|f| f.summary.contains("Token")));
        assert!(frames.iter().any(|f| f.summary.contains("Who-Is")));
        assert!(frames.iter().any(|f| f.error), "crc fault frame expected");
    }

    #[test]
    fn pcapng_structure() {
        let c = cfg("modbus", vec![]);
        let frames: Vec<FrameRecord> = simulator_cycle(&c, 0)
            .into_iter()
            .enumerate()
            .map(|(i, (b, m))| make_frame(i as u64 + 1, b, m.as_deref(), &c, "simulator"))
            .collect();
        let data = build_pcapng(&frames, "SIMULATOR");
        assert_eq!(&data[0..4], &[0x0A, 0x0D, 0x0D, 0x0A]); // SHB type
        // walk blocks
        let mut off = 0;
        let mut types = Vec::new();
        while off + 12 <= data.len() {
            let t = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
            let total = u32::from_le_bytes(data[off + 4..off + 8].try_into().unwrap()) as usize;
            assert!(total >= 12 && off + total <= data.len(), "block at {off}");
            let trailing =
                u32::from_le_bytes(data[off + total - 4..off + total].try_into().unwrap());
            assert_eq!(trailing as usize, total);
            types.push(t);
            off += total;
        }
        assert_eq!(off, data.len());
        assert_eq!(types[0], 0x0A0D0D0A);
        assert_eq!(types[1], 1); // IDB
        assert_eq!(types.iter().filter(|&&t| t == 6).count(), frames.len()); // EPBs
    }

    #[test]
    fn range_and_format_parse() {
        assert_eq!(parse_range("1–4"), vec![1, 2, 3, 4]);
        assert_eq!(parse_range("9"), vec![9]);
        assert_eq!(bits_per_char("8N1"), 10);
        assert_eq!(bits_per_char("8E1"), 11);
        assert_eq!(adapter_guess(Some(0x0403), Some("USB RS485 Cable"), None), "RS485");
        assert_eq!(adapter_guess(None, Some("USB Serial"), None), "unknown");
    }
}
