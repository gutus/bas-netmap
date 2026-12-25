//! BACnet/IP minimal read-only client (Slice 2): Who-Is broadcast, I-Am
//! parse, ReadProperty for device object-name / model-name /
//! firmware-revision / vendor-name. No writes, ever.

use serde::Serialize;
use std::net::{Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant};

pub const DEFAULT_PORT: u16 = 47808;

#[derive(Debug, Clone, Serialize, Default)]
pub struct BacnetDevice {
    pub ip: String,
    pub instance: u32,
    pub max_apdu: u16,
    pub segmentation: String,
    pub vendor_id: u16,
    pub object_name: Option<String>,
    pub model_name: Option<String>,
    pub firmware_revision: Option<String>,
    pub vendor_name: Option<String>,
}

/// BACnet/IP Who-Is (global broadcast, no range limits).
/// BVLC Original-Broadcast-NPDU + NPDU + Unconfirmed Who-Is.
pub fn encode_who_is() -> Vec<u8> {
    vec![
        0x81, 0x0B, 0x00, 0x0C, // BVLC: type, function broadcast, length 12
        0x01, 0x20, 0xFF, 0xFF, 0x00, 0xFF, // NPDU: version, control (dest present), DNET broadcast, DLEN 0, hop 255
        0x10, 0x08, // APDU: unconfirmed request, service Who-Is (8)
    ]
}

/// Who-Is as Original-Unicast for targeted probing (Wi-Fi/VPN friendly).
pub fn encode_who_is_unicast() -> Vec<u8> {
    vec![
        0x81, 0x0A, 0x00, 0x08, // BVLC unicast, length 8
        0x01, 0x00, // NPDU version, control
        0x10, 0x08, // Who-Is
    ]
}

fn segmentation_label(v: u8) -> &'static str {
    match v {
        0 => "segmented-both",
        1 => "segmented-transmit",
        2 => "segmented-receive",
        _ => "no-segmentation",
    }
}

/// Parse an I-Am APDU payload (after BVLC+NPDU). Returns
/// (instance, max_apdu, segmentation, vendor_id).
pub fn parse_i_am_apdu(apdu: &[u8]) -> Option<(u32, u16, String, u16)> {
    // 0x10 unconfirmed, 0x00 I-Am service, then tagged values:
    // [0] object identifier (application tag 12, len 4): type 8 (device) << 22 | instance
    // [1] max APDU (unsigned), [2] segmentation (enumerated), [3] vendor id (unsigned)
    if apdu.len() < 2 || apdu[0] != 0x10 || apdu[1] != 0x00 {
        return None;
    }
    let mut i = 2;
    // Object identifier
    if i >= apdu.len() || apdu[i] != 0xC4 {
        return None;
    }
    i += 1;
    if i + 4 > apdu.len() {
        return None;
    }
    let oid = u32::from_be_bytes([apdu[i], apdu[i + 1], apdu[i + 2], apdu[i + 3]]);
    i += 4;
    let object_type = oid >> 22;
    if object_type != 8 {
        return None;
    }
    let instance = oid & 0x3F_FFFF;
    let (max_apdu, next) = read_unsigned(apdu, i)?;
    i = next;
    let (seg, next) = read_enumerated(apdu, i)?;
    i = next;
    let (vendor, _) = read_unsigned(apdu, i)?;
    Some((instance, max_apdu as u16, segmentation_label(seg as u8).to_string(), vendor as u16))
}

fn read_unsigned(data: &[u8], offset: usize) -> Option<(u32, usize)> {
    let tag = *data.get(offset)?;
    if tag & 0xF0 != 0x20 {
        return None; // application tag 2 = unsigned int
    }
    let len = (tag & 0x07) as usize;
    if len == 0 || len > 4 || offset + 1 + len > data.len() {
        return None;
    }
    let mut value: u32 = 0;
    for b in &data[offset + 1..offset + 1 + len] {
        value = (value << 8) | *b as u32;
    }
    Some((value, offset + 1 + len))
}

fn read_enumerated(data: &[u8], offset: usize) -> Option<(u32, usize)> {
    let tag = *data.get(offset)?;
    if tag & 0xF0 != 0x90 {
        return None; // application tag 9 = enumerated
    }
    let len = (tag & 0x07) as usize;
    if len == 0 || len > 4 || offset + 1 + len > data.len() {
        return None;
    }
    let mut value: u32 = 0;
    for b in &data[offset + 1..offset + 1 + len] {
        value = (value << 8) | *b as u32;
    }
    Some((value, offset + 1 + len))
}

/// Strip BVLC + NPDU, returning the APDU slice.
pub fn apdu_from_bvlc(packet: &[u8]) -> Option<&[u8]> {
    if packet.len() < 4 || packet[0] != 0x81 {
        return None;
    }
    let len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    let end = len.min(packet.len());
    if end <= 4 {
        return None;
    }
    let npdu = &packet[4..end];
    if npdu.is_empty() || npdu[0] != 0x01 {
        return None;
    }
    let control = *npdu.get(1)?;
    let mut i = 2;
    if control & 0x20 != 0 {
        // Destination: DNET(2) DLEN(1) DADR(DLEN)
        let dlen = *npdu.get(i + 2)? as usize;
        i += 3 + dlen;
    }
    if control & 0x08 != 0 {
        // Source: SNET(2) SLEN(1) SADR(SLEN)
        let slen = *npdu.get(i + 2)? as usize;
        i += 3 + slen;
    }
    if control & 0x20 != 0 {
        i += 1; // hop count
    }
    npdu.get(i..)
}

pub fn parse_i_am_packet(packet: &[u8], source_ip: Ipv4Addr) -> Option<BacnetDevice> {
    let apdu = apdu_from_bvlc(packet)?;
    let (instance, max_apdu, segmentation, vendor_id) = parse_i_am_apdu(apdu)?;
    Some(BacnetDevice {
        ip: source_ip.to_string(),
        instance,
        max_apdu,
        segmentation,
        vendor_id,
        ..Default::default()
    })
}

/// ReadProperty confirmed request for device object property.
/// Property ids: object-name 77, model-name 70, firmware-revision 44,
/// vendor-name 121, vendor-identifier 120.
pub fn encode_read_property(instance: u32, property_id: u32, invoke_id: u8) -> Vec<u8> {
    encode_read_property_object(8, instance, property_id, invoke_id)
}

/// ReadProperty for any object (Slice 4 live values, read-only).
/// Object types: analog-input 0, analog-output 1, analog-value 2,
/// binary-input 3, binary-output 4, binary-value 5, device 8,
/// multi-state-input 13, multi-state-value 19. Property present-value 85,
/// units 117, object-name 77, status-flags 111.
pub fn encode_read_property_object(
    object_type: u32,
    instance: u32,
    property_id: u32,
    invoke_id: u8,
) -> Vec<u8> {
    let oid: u32 = (object_type << 22) | (instance & 0x3F_FFFF);
    let mut apdu = vec![
        0x00, // confirmed request, no segmentation, max APDU 1476 (0x05 in low bits set below)
        0x05, // max segments / max APDU: 1476
        invoke_id,
        0x0C, // service ReadProperty (12)
        0x0C, // context tag 0, length 4: object identifier
    ];
    apdu.extend_from_slice(&oid.to_be_bytes());
    // context tag 1: property identifier (enumerated, minimal length)
    let prop_bytes = minimal_bytes(property_id);
    apdu.push(0x19); // context 1, length follows in next byte form used by many stacks: actually 0x19 = ctx1 len1
    // Rebuild correctly: tag byte = (1<<4)|0x08|len
    apdu.pop();
    apdu.push(0x18 | prop_bytes.len() as u8);
    apdu.extend_from_slice(&prop_bytes);
    let mut packet = vec![0x81, 0x0A, 0x00, 0x00, 0x01, 0x00];
    packet.extend_from_slice(&apdu);
    let len = packet.len() as u16;
    packet[2..4].copy_from_slice(&len.to_be_bytes());
    packet
}

fn minimal_bytes(mut v: u32) -> Vec<u8> {
    if v == 0 {
        return vec![0];
    }
    let mut bytes = Vec::new();
    while v > 0 {
        bytes.push((v & 0xFF) as u8);
        v >>= 8;
    }
    bytes.reverse();
    bytes
}

/// Parse a ComplexACK ReadProperty response, extracting a character-string
/// value if present. Returns None for Error/Reject/Abort or other types.
pub fn parse_read_property_string(packet: &[u8], invoke_id: u8) -> Option<String> {
    let apdu = apdu_from_bvlc(packet)?;
    // ComplexACK: 0x30, invoke id, service 0x0C, [0] oid, [1] prop, [3] opening, value, [3] closing
    if apdu.len() < 4 || apdu[0] & 0xF0 != 0x30 || apdu[1] != invoke_id || apdu[2] != 0x0C {
        return None;
    }
    let mut i = 3;
    // [0] object id
    if apdu.get(i)? & 0xF8 != 0x08 {
        return None;
    }
    i += 1 + (apdu[i] & 0x07) as usize;
    // [1] property id
    if apdu.get(i)? & 0xF8 != 0x18 {
        return None;
    }
    i += 1 + (apdu[i] & 0x07) as usize;
    // optional [2] array index
    if apdu.get(i).map(|b| b & 0xF8 == 0x28).unwrap_or(false) {
        i += 1 + (apdu[i] & 0x07) as usize;
    }
    // [3] opening tag 0x3E
    if apdu.get(i) != Some(&0x3E) {
        return None;
    }
    i += 1;
    // Character string: application tag 7. Length may be extended (0x75 0xFE len16 / 0xFF len32)
    let tag = *apdu.get(i)?;
    if tag & 0xF0 != 0x70 {
        return None;
    }
    let mut len = (tag & 0x07) as usize;
    i += 1;
    if len == 5 {
        // extended length marker in low bits is 5 per BACnet encoding
        let marker = *apdu.get(i)?;
        i += 1;
        if marker == 254 {
            len = u16::from_be_bytes([*apdu.get(i)?, *apdu.get(i + 1)?]) as usize;
            i += 2;
        } else if marker == 255 {
            len = u32::from_be_bytes([*apdu.get(i)?, *apdu.get(i + 1)?, *apdu.get(i + 2)?, *apdu.get(i + 3)?]) as usize;
            i += 4;
        } else {
            len = marker as usize;
        }
    }
    if i + len > apdu.len() || len == 0 {
        return None;
    }
    let encoding = apdu[i];
    let bytes = &apdu[i + 1..i + len];
    match encoding {
        0 => Some(String::from_utf8_lossy(bytes).trim().to_string()), // UTF-8 / ANSI X3.4
        _ => Some(String::from_utf8_lossy(bytes).trim().to_string()),
    }
}

fn read_property_string(
    socket: &UdpSocket,
    target: Ipv4Addr,
    port: u16,
    instance: u32,
    property_id: u32,
    invoke_id: u8,
    timeout: Duration,
) -> Option<String> {
    let packet = encode_read_property(instance, property_id, invoke_id);
    socket.connect((target, port)).ok()?;
    socket.send(&packet).ok()?;
    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 2048];
    loop {
        let remaining = deadline.checked_duration_since(Instant::now())?;
        socket.set_read_timeout(Some(remaining)).ok()?;
        let (n, from) = socket.recv_from(&mut buf).ok()?;
        if from.ip() != std::net::IpAddr::V4(target) {
            continue;
        }
        if let Some(value) = parse_read_property_string(&buf[..n], invoke_id) {
            if !value.is_empty() {
                return Some(value);
            }
            return None;
        }
        // Error/Reject for this invoke id: stop waiting.
        if let Some(apdu) = apdu_from_bvlc(&buf[..n]) {
            if apdu.len() >= 2 && apdu[1] == invoke_id && apdu[0] & 0xF0 != 0x30 {
                return None;
            }
        }
    }
}

/// Enrich a discovered BACnet device with read-only identity properties.
/// Best effort: failures leave fields None, never fail the scan.
pub fn enrich_device(device: &mut BacnetDevice, port: u16, timeout: Duration) {
    let Ok(ip) = device.ip.parse::<Ipv4Addr>() else { return };
    let Ok(socket) = UdpSocket::bind("0.0.0.0:0") else { return };
    device.object_name = read_property_string(&socket, ip, port, device.instance, 77, 0x21, timeout);
    device.model_name = read_property_string(&socket, ip, port, device.instance, 70, 0x22, timeout);
    device.firmware_revision = read_property_string(&socket, ip, port, device.instance, 44, 0x23, timeout);
    device.vendor_name = read_property_string(&socket, ip, port, device.instance, 121, 0x24, timeout);
}

/// Send Who-Is to broadcast + optional unicast targets and collect I-Am
/// replies for `collect` duration. Bounded and read-only. Unicast uses a
/// connected socket per target (also helps where broadcast is filtered,
/// e.g. Wi-Fi client isolation / VPN).
pub fn who_is_collect(
    broadcast: Option<Ipv4Addr>,
    unicast_targets: &[Ipv4Addr],
    port: u16,
    collect: Duration,
) -> Vec<BacnetDevice> {
    let mut devices: Vec<BacnetDevice> = Vec::new();
    let deadline = Instant::now() + collect;

    // Unicast probes in bounded threads.
    let targets: Vec<Ipv4Addr> = unicast_targets.iter().take(512).cloned().collect();
    let (tx, rx) = std::sync::mpsc::channel::<BacnetDevice>();
    let chunks: Vec<Vec<Ipv4Addr>> = {
        let mut c: Vec<Vec<Ipv4Addr>> = (0..32).map(|_| Vec::new()).collect();
        for (i, t) in targets.into_iter().enumerate() {
            c[i % 32].push(t);
        }
        c
    };
    let mut handles = Vec::new();
    for chunk in chunks {
        if chunk.is_empty() {
            continue;
        }
        let tx = tx.clone();
        handles.push(std::thread::spawn(move || {
            for target in chunk {
                let Ok(socket) = UdpSocket::bind("0.0.0.0:0") else {
                    continue;
                };
                if socket.connect((target, port)).is_err() {
                    continue;
                }
                if socket.send(&encode_who_is_unicast()).is_err() {
                    continue;
                }
                let _ = socket.set_read_timeout(Some(collect));
                let mut buf = [0u8; 2048];
                if let Ok(n) = socket.recv(&mut buf) {
                    if let Some(device) = parse_i_am_packet(&buf[..n], target) {
                        let _ = tx.send(device);
                    }
                }
            }
        }));
    }
    drop(tx);

    // Broadcast probe + collect on the main socket.
    if let Some(bc) = broadcast {
        if let Ok(socket) = UdpSocket::bind("0.0.0.0:0") {
            let _ = socket.set_broadcast(true);
            let _ = socket.send_to(&encode_who_is(), (bc, port));
            let _ = socket.send_to(&encode_who_is(), (Ipv4Addr::BROADCAST, port));
            let mut buf = [0u8; 2048];
            loop {
                let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                    break;
                };
                if socket.set_read_timeout(Some(remaining)).is_err() {
                    break;
                }
                match socket.recv_from(&mut buf) {
                    Ok((n, from)) => {
                        if let std::net::IpAddr::V4(ip) = from.ip() {
                            if let Some(device) = parse_i_am_packet(&buf[..n], ip) {
                                if !devices
                                    .iter()
                                    .any(|d| d.ip == device.ip && d.instance == device.instance)
                                {
                                    devices.push(device);
                                }
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }

    for h in handles {
        let _ = h.join();
    }
    for device in rx.into_iter() {
        if !devices
            .iter()
            .any(|d| d.ip == device.ip && d.instance == device.instance)
        {
            devices.push(device);
        }
    }
    devices
}

/// Build an I-Am packet (simulator + tests).
pub fn encode_i_am(instance: u32, max_apdu: u16, segmentation: u8, vendor_id: u16) -> Vec<u8> {
    let oid: u32 = (8 << 22) | (instance & 0x3F_FFFF);
    let mut apdu = vec![0x10, 0x00, 0xC4];
    apdu.extend_from_slice(&oid.to_be_bytes());
    let max_bytes = minimal_bytes(max_apdu as u32);
    apdu.push(0x20 | max_bytes.len() as u8);
    apdu.extend_from_slice(&max_bytes);
    apdu.push(0x91);
    apdu.push(segmentation);
    let vendor_bytes = minimal_bytes(vendor_id as u32);
    apdu.push(0x20 | vendor_bytes.len() as u8);
    apdu.extend_from_slice(&vendor_bytes);
    let mut packet = vec![0x81, 0x0B, 0x00, 0x00, 0x01, 0x20, 0xFF, 0xFF, 0x00, 0xFF];
    packet.extend_from_slice(&apdu);
    let len = packet.len() as u16;
    packet[2..4].copy_from_slice(&len.to_be_bytes());
    packet
}

/// Build a ComplexACK ReadProperty character-string response (simulator).
pub fn encode_read_property_string_response(
    instance: u32,
    property_id: u32,
    invoke_id: u8,
    value: &str,
) -> Vec<u8> {
    let oid: u32 = (8 << 22) | (instance & 0x3F_FFFF);
    let mut apdu = vec![0x30, invoke_id, 0x0C, 0x0C];
    apdu.extend_from_slice(&oid.to_be_bytes());
    let prop_bytes = minimal_bytes(property_id);
    apdu.push(0x18 | prop_bytes.len() as u8);
    apdu.extend_from_slice(&prop_bytes);
    apdu.push(0x3E);
    let payload_len = value.len() + 1; // encoding byte + text
    if payload_len < 5 {
        apdu.push(0x70 | payload_len as u8);
    } else if payload_len < 254 {
        apdu.push(0x75);
        apdu.push(payload_len as u8);
    } else {
        apdu.push(0x75);
        apdu.push(254);
        apdu.extend_from_slice(&(payload_len as u16).to_be_bytes());
    }
    apdu.push(0); // UTF-8 encoding
    apdu.extend_from_slice(value.as_bytes());
    apdu.push(0x3F);
    let mut packet = vec![0x81, 0x0A, 0x00, 0x00, 0x01, 0x00];
    packet.extend_from_slice(&apdu);
    let len = packet.len() as u16;
    packet[2..4].copy_from_slice(&len.to_be_bytes());
    packet
}

/// Parsed BACnet application value (Slice 4 live values).
#[derive(Debug, Clone, PartialEq)]
pub enum BacnetValue {
    Real(f32),
    Unsigned(u32),
    Signed(i32),
    Enumerated(u32),
    Boolean(bool),
    Text(String),
}

impl BacnetValue {
    pub fn display(&self) -> String {
        match self {
            BacnetValue::Real(v) => format!("{v:.2}"),
            BacnetValue::Unsigned(v) => v.to_string(),
            BacnetValue::Signed(v) => v.to_string(),
            BacnetValue::Enumerated(v) => v.to_string(),
            BacnetValue::Boolean(v) => if *v { "active".into() } else { "inactive".into() },
            BacnetValue::Text(v) => v.clone(),
        }
    }
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            BacnetValue::Real(v) => Some(*v as f64),
            BacnetValue::Unsigned(v) => Some(*v as f64),
            BacnetValue::Signed(v) => Some(*v as f64),
            BacnetValue::Enumerated(v) => Some(*v as f64),
            _ => None,
        }
    }
}

/// Parse a ComplexACK ReadProperty value (any application type).
pub fn parse_read_property_value(packet: &[u8], invoke_id: u8) -> Option<BacnetValue> {
    let apdu = apdu_from_bvlc(packet)?;
    if apdu.len() < 4 || apdu[0] & 0xF0 != 0x30 || apdu[1] != invoke_id || apdu[2] != 0x0C {
        return None;
    }
    let mut i = 3;
    if apdu.get(i)? & 0xF8 != 0x08 {
        return None;
    }
    i += 1 + (apdu[i] & 0x07) as usize;
    if apdu.get(i)? & 0xF8 != 0x18 {
        return None;
    }
    i += 1 + (apdu[i] & 0x07) as usize;
    if apdu.get(i).map(|b| b & 0xF8 == 0x28).unwrap_or(false) {
        i += 1 + (apdu[i] & 0x07) as usize;
    }
    if apdu.get(i) != Some(&0x3E) {
        return None;
    }
    i += 1;
    let tag = *apdu.get(i)?;
    let app_tag = tag >> 4;
    let mut len = (tag & 0x07) as usize;
    i += 1;
    if len == 5 {
        let marker = *apdu.get(i)?;
        i += 1;
        if marker == 254 {
            len = u16::from_be_bytes([*apdu.get(i)?, *apdu.get(i + 1)?]) as usize;
            i += 2;
        } else if marker == 255 {
            len = u32::from_be_bytes([*apdu.get(i)?, *apdu.get(i + 1)?, *apdu.get(i + 2)?, *apdu.get(i + 3)?]) as usize;
            i += 4;
        } else {
            len = marker as usize;
        }
    }
    let data = apdu.get(i..i + len)?;
    match app_tag {
        1 => Some(BacnetValue::Boolean(len != 0)), // boolean: length field is value
        2 => {
            let mut v = 0u32;
            for b in data { v = (v << 8) | *b as u32; }
            Some(BacnetValue::Unsigned(v))
        }
        3 => {
            let mut v: i32 = if data.first().map(|b| b & 0x80 != 0).unwrap_or(false) { -1 } else { 0 };
            for b in data { v = (v << 8) | *b as i32; }
            Some(BacnetValue::Signed(v))
        }
        4 if len == 4 => Some(BacnetValue::Real(f32::from_be_bytes([data[0], data[1], data[2], data[3]]))),
        7 if len >= 1 => Some(BacnetValue::Text(
            String::from_utf8_lossy(&data[1..]).trim().to_string(),
        )),
        9 => {
            let mut v = 0u32;
            for b in data { v = (v << 8) | *b as u32; }
            Some(BacnetValue::Enumerated(v))
        }
        _ => None,
    }
}

/// Read one property value read-only (present-value etc).
pub fn read_property_value(
    ip: Ipv4Addr,
    port: u16,
    object_type: u32,
    instance: u32,
    property_id: u32,
    invoke_id: u8,
    timeout: Duration,
) -> Option<BacnetValue> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect((ip, port)).ok()?;
    socket
        .send(&encode_read_property_object(object_type, instance, property_id, invoke_id))
        .ok()?;
    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 2048];
    loop {
        let remaining = deadline.checked_duration_since(Instant::now())?;
        socket.set_read_timeout(Some(remaining)).ok()?;
        let (n, from) = socket.recv_from(&mut buf).ok()?;
        if from.ip() != std::net::IpAddr::V4(ip) {
            continue;
        }
        if let Some(v) = parse_read_property_value(&buf[..n], invoke_id) {
            return Some(v);
        }
        if let Some(apdu) = apdu_from_bvlc(&buf[..n]) {
            if apdu.len() >= 2 && apdu[1] == invoke_id && apdu[0] & 0xF0 != 0x30 {
                return None; // Error/Reject/Abort
            }
        }
    }
}

/// BACnet engineering units (subset) label.
pub fn units_label(code: u32) -> String {
    match code {
        62 => "°C".into(),
        64 => "°F".into(),
        53 => "Pa".into(),
        54 => "kPa".into(),
        95 => "no units".into(),
        98 => "%".into(),
        27 => "V".into(),
        3 => "A".into(),
        48 => "kW".into(),
        19 => "kWh".into(),
        87 => "m³/h".into(),
        74 => "L/s".into(),
        other => format!("units {other}"),
    }
}

/// Build a ComplexACK ReadProperty REAL response (simulator + tests).
pub fn encode_read_property_real_response(
    object_type: u32,
    instance: u32,
    property_id: u32,
    invoke_id: u8,
    value: f32,
) -> Vec<u8> {
    let oid: u32 = (object_type << 22) | (instance & 0x3F_FFFF);
    let mut apdu = vec![0x30, invoke_id, 0x0C, 0x0C];
    apdu.extend_from_slice(&oid.to_be_bytes());
    let prop_bytes = minimal_bytes(property_id);
    apdu.push(0x18 | prop_bytes.len() as u8);
    apdu.extend_from_slice(&prop_bytes);
    apdu.push(0x3E);
    apdu.push(0x44); // application tag 4 (real), length 4
    apdu.extend_from_slice(&value.to_be_bytes());
    apdu.push(0x3F);
    let mut packet = vec![0x81, 0x0A, 0x00, 0x00, 0x01, 0x00];
    packet.extend_from_slice(&apdu);
    let len = packet.len() as u16;
    packet[2..4].copy_from_slice(&len.to_be_bytes());
    packet
}

#[cfg(test)]
mod value_tests {
    use super::*;

    #[test]
    fn present_value_real_roundtrip() {
        let req = encode_read_property_object(0, 1, 85, 0x31);
        assert_eq!(req[0], 0x81);
        let resp = encode_read_property_real_response(0, 1, 85, 0x31, 12.8);
        let v = parse_read_property_value(&resp, 0x31).unwrap();
        assert!((v.as_f64().unwrap() - 12.8).abs() < 0.01);
        assert_eq!(parse_read_property_value(&resp, 0x32), None);
    }

    #[test]
    fn units_labels() {
        assert_eq!(units_label(62), "°C");
        assert_eq!(units_label(95), "no units");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_is_encoding() {
        let pkt = encode_who_is();
        assert_eq!(pkt[0], 0x81);
        assert_eq!(pkt[1], 0x0B);
        assert_eq!(u16::from_be_bytes([pkt[2], pkt[3]]) as usize, pkt.len());
        assert_eq!(&pkt[pkt.len() - 2..], &[0x10, 0x08]);
    }

    #[test]
    fn i_am_roundtrip() {
        let pkt = encode_i_am(2101, 1476, 3, 999);
        let device = parse_i_am_packet(&pkt, Ipv4Addr::new(192, 168, 1, 21)).unwrap();
        assert_eq!(device.instance, 2101);
        assert_eq!(device.max_apdu, 1476);
        assert_eq!(device.segmentation, "no-segmentation");
        assert_eq!(device.vendor_id, 999);
    }

    #[test]
    fn i_am_known_fixture() {
        // Captured-style I-Am: instance 1001, max APDU 1476, seg both, vendor 5
        let pkt: Vec<u8> = vec![
            0x81, 0x0B, 0x00, 0x19, 0x01, 0x20, 0xFF, 0xFF, 0x00, 0xFF, 0x10, 0x00, 0xC4, 0x02,
            0x00, 0x03, 0xE9, 0x22, 0x05, 0xC4, 0x91, 0x00, 0x21, 0x05,
        ];
        let device = parse_i_am_packet(&pkt, Ipv4Addr::new(10, 0, 0, 5)).unwrap();
        assert_eq!(device.instance, 1001);
        assert_eq!(device.max_apdu, 1476);
        assert_eq!(device.segmentation, "segmented-both");
        assert_eq!(device.vendor_id, 5);
    }

    #[test]
    fn read_property_roundtrip() {
        let req = encode_read_property(2101, 77, 0x21);
        assert_eq!(req[0], 0x81);
        let resp = encode_read_property_string_response(2101, 77, 0x21, "AHU-01 Controller");
        assert_eq!(
            parse_read_property_string(&resp, 0x21).as_deref(),
            Some("AHU-01 Controller")
        );
        assert_eq!(parse_read_property_string(&resp, 0x22), None);
    }
}
