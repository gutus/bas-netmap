//! Loopback simulator responders (Slice 2): virtual BACnet/IP device and
//! virtual Modbus TCP device on 127.0.0.1 for tests and the clearly
//! labelled in-app simulator scan mode. Never presented as a real site.

use serde::Serialize;
use std::io::{Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use super::bacnet;
use super::modbus;
use super::tools;

#[derive(Debug, Clone, Serialize)]
pub struct SimulatorInfo {
    pub running: bool,
    pub label: String,
    pub bacnet_port: Option<u16>,
    pub modbus_port: Option<u16>,
    pub bacnet_instance: u32,
    pub snmp_port: Option<u16>,
    pub scan_range: String,
}

pub struct Simulator {
    stop: Arc<AtomicBool>,
    pub bacnet_port: u16,
    pub modbus_port: u16,
    pub bacnet_instance: u32,
    pub snmp_port: u16,
}

impl Simulator {
    pub fn start() -> std::io::Result<Simulator> {
        let stop = Arc::new(AtomicBool::new(false));
        let bacnet_instance = 2101;

        // --- Virtual BACnet/IP device (UDP) ---
        let udp = UdpSocket::bind("127.0.0.1:0")?;
        let bacnet_port = udp.local_addr()?.port();
        udp.set_read_timeout(Some(Duration::from_millis(200)))?;
        {
            let stop = stop.clone();
            thread::spawn(move || {
                let mut socket = udp;
                let mut buf = [0u8; 2048];
                while !stop.load(Ordering::Relaxed) {
                    match socket.recv_from(&mut buf) {
                        Ok((n, from)) => {
                            let packet = buf[..n].to_vec();
                            let reply = bacnet_reply(&packet, bacnet_instance);
                            if let Some(reply) = reply {
                                // Reply from the simulator port via a
                                // connected clone, then rebind the listener
                                // (connect filters the shared socket).
                                if let Ok(clone) = socket.try_clone() {
                                    if clone.connect(from).is_ok() {
                                        let _ = clone.send(&reply);
                                    }
                                }
                                drop(socket);
                                socket = rebind_udp(bacnet_port);
                            }
                        }
                        Err(_) => continue,
                    }
                }
            });
        }

        // --- Virtual Modbus TCP device ---
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let modbus_port = listener.local_addr()?.port();
        listener.set_nonblocking(true)?;
        {
            let stop = stop.clone();
            thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let stop = stop.clone();
                            thread::spawn(move || {
                                let _ = stream.set_nodelay(true);
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                                let mut header = [0u8; 7];
                                while !stop.load(Ordering::Relaxed) {
                                    if stream.read_exact(&mut header).is_err() {
                                        break;
                                    }
                                    let transaction = u16::from_be_bytes([header[0], header[1]]);
                                    let length =
                                        u16::from_be_bytes([header[4], header[5]]) as usize;
                                    if length == 0 || length > 512 {
                                        break;
                                    }
                                    let unit = header[6];
                                    let mut pdu = vec![0u8; length - 1];
                                    if stream.read_exact(&mut pdu).is_err() {
                                        break;
                                    }
                                    let reply = match pdu.first() {
                                        Some(0x2B) => modbus::encode_mei_response(
                                            transaction,
                                            unit,
                                            &[
                                                (0x00, "Simulator Controls"),
                                                (0x01, "SIM-VFD-01"),
                                                (0x02, "sim-1.0"),
                                                (0x04, "VFD Pump-01 (SIMULATOR)"),
                                            ],
                                        ),
                                        Some(0x03) => modbus::encode_fc03_response(
                                            transaction,
                                            unit,
                                            &[2304, 126, 500, 0],
                                        ),
                                        Some(f) => modbus::encode_exception_response(
                                            transaction,
                                            unit,
                                            *f,
                                            1,
                                        ),
                                        None => break,
                                    };
                                    if stream.write_all(&reply).is_err() {
                                        break;
                                    }
                                }
                            });
                        }
                        Err(_) => thread::sleep(Duration::from_millis(50)),
                    }
                }
            });
        }

        // --- Virtual SNMP switch (UDP, Slice 4) ---
        let snmp_socket = UdpSocket::bind("127.0.0.1:0")?;
        let snmp_port = snmp_socket.local_addr()?.port();
        snmp_socket.set_read_timeout(Some(Duration::from_millis(200)))?;
        {
            let stop = stop.clone();
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while !stop.load(Ordering::Relaxed) {
                    match snmp_socket.recv_from(&mut buf) {
                        Ok((n, from)) => {
                            if let Some(reply) = snmp_reply(&buf[..n]) {
                                let _ = snmp_socket.send_to(&reply, from);
                            }
                        }
                        Err(_) => continue,
                    }
                }
            });
        }

        Ok(Simulator {
            stop,
            bacnet_port,
            modbus_port,
            bacnet_instance,
            snmp_port,
        })
    }

    pub fn info(&self) -> SimulatorInfo {
        SimulatorInfo {
            running: true,
            label: "SIMULATOR / SAMPLE DATA — loopback virtual devices, not a real site".into(),
            bacnet_port: Some(self.bacnet_port),
            modbus_port: Some(self.modbus_port),
            bacnet_instance: self.bacnet_instance,
            snmp_port: Some(self.snmp_port),
            scan_range: "127.0.0.1/32".into(),
        }
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

impl Drop for Simulator {
    fn drop(&mut self) {
        self.stop();
    }
}

fn parse_property_id(apdu: &[u8]) -> Option<u32> {
    // apdu: 00 05 invoke 0C [0]oid(0x0C + 4) [1]prop(0x18|len + bytes)
    let mut i = 4;
    if apdu.get(i)? & 0xF8 != 0x08 {
        return None;
    }
    i += 1 + (apdu[i] & 0x07) as usize;
    if apdu.get(i)? & 0xF8 != 0x18 {
        return None;
    }
    let len = (apdu[i] & 0x07) as usize;
    i += 1;
    let mut value: u32 = 0;
    for b in apdu.get(i..i + len)? {
        value = (value << 8) | *b as u32;
    }
    Some(value)
}

fn bacnet_reply(packet: &[u8], bacnet_instance: u32) -> Option<Vec<u8>> {
    let apdu = bacnet::apdu_from_bvlc(packet)?;
    if apdu.len() >= 2 && apdu[0] == 0x10 && apdu[1] == 0x08 {
        // Who-Is -> I-Am
        return Some(bacnet::encode_i_am(bacnet_instance, 1476, 3, 999));
    }
    if apdu.len() >= 4 && apdu[0] & 0xF0 == 0x00 && apdu[3] == 0x0C {
        // Confirmed ReadProperty
        let invoke_id = apdu[2];
        let property_id = parse_property_id(apdu).unwrap_or(77);
        let (object_type, object_instance) = parse_object_id(apdu).unwrap_or((8, bacnet_instance));
        // Slice 4 live values: present-value REAL + units enumerated.
        if property_id == 85 {
            let value = if object_type == 0 { 12.8 } else { 21.5 };
            return Some(bacnet::encode_read_property_real_response(
                object_type,
                object_instance,
                property_id,
                invoke_id,
                value,
            ));
        }
        if property_id == 117 {
            // units = degrees Celsius (62), enumerated response via REAL
            // encoder shape is wrong; use string-free enumerated builder.
            return Some(encode_enumerated_response(
                object_type,
                object_instance,
                property_id,
                invoke_id,
                62,
            ));
        }
        let value = match property_id {
            77 => {
                if object_type == 0 {
                    "Supply Air Temp (SIMULATOR)"
                } else {
                    "AHU-01 Controller (SIMULATOR)"
                }
            }
            70 => "SIM-AHU-CTRL-01",
            44 => "sim-1.0.0",
            121 => "Simulator Controls",
            _ => "SIMULATOR",
        };
        return Some(bacnet::encode_read_property_string_response(
            bacnet_instance,
            property_id,
            invoke_id,
            value,
        ));
    }
    None
}

fn parse_object_id(apdu: &[u8]) -> Option<(u32, u32)> {
    // apdu: 00 05 invoke 0C 0C oid(4)
    if apdu.len() < 9 || apdu[4] != 0x0C {
        return None;
    }
    let oid = u32::from_be_bytes([apdu[5], apdu[6], apdu[7], apdu[8]]);
    Some((oid >> 22, oid & 0x3F_FFFF))
}

fn encode_enumerated_response(
    object_type: u32,
    instance: u32,
    property_id: u32,
    invoke_id: u8,
    value: u32,
) -> Vec<u8> {
    let oid: u32 = (object_type << 22) | (instance & 0x3F_FFFF);
    let mut apdu = vec![0x30, invoke_id, 0x0C, 0x0C];
    apdu.extend_from_slice(&oid.to_be_bytes());
    apdu.push(0x19);
    apdu.push(property_id as u8);
    apdu.push(0x3E);
    apdu.push(0x91); // application tag 9 enumerated, len 1
    apdu.push(value as u8);
    apdu.push(0x3F);
    let mut packet = vec![0x81, 0x0A, 0x00, 0x00, 0x01, 0x00];
    packet.extend_from_slice(&apdu);
    let len = packet.len() as u16;
    packet[2..4].copy_from_slice(&len.to_be_bytes());
    packet
}

/// Simulator SNMP switch: sysName/sysDescr/ifNumber + ifDescr walk +
/// one LLDP neighbor. Community must match "public" (read-only).
fn snmp_reply(packet: &[u8]) -> Option<Vec<u8>> {
    // Reuse response parser shape check via request parse: extract OIDs by
    // scanning for known prefixes is fragile; instead decode with tools
    // request encoder inverse — simple BER walk here.
    let vars = parse_snmp_request_oids(packet)?;
    let (pdu_type, oids) = vars;
    let table: &[(&str, &str)] = &[
        ("1.3.6.1.2.1.1.1.0", "SIMULATOR BAS switch (NetMap virtual)"),
        ("1.3.6.1.2.1.1.5.0", "BAS-SWITCH-01-SIM"),
        ("1.3.6.1.2.1.2.1.0", "4"),
        ("1.3.6.1.2.1.2.2.1.2.1", "Gi1/0/1"),
        ("1.3.6.1.2.1.2.2.1.2.2", "Gi1/0/2"),
        ("1.3.6.1.2.1.2.2.1.2.3", "Gi1/0/3"),
        ("1.3.6.1.2.1.2.2.1.2.4", "Gi1/0/4"),
        ("1.0.8802.1.1.2.1.4.1.1.9.0.1.1", "AHU-01-SIM"),
    ];
    let mut out: Vec<(&str, &str)> = Vec::new();
    for oid in &oids {
        if pdu_type == 0xA1 {
            // GetNext: first table entry strictly after oid (lexicographic
            // on numeric parts).
            let next = table
                .iter()
                .filter(|(k, _)| oid_cmp(k, oid) == std::cmp::Ordering::Greater)
                .min_by(|a, b| oid_cmp(a.0, b.0));
            match next {
                Some((k, v)) => out.push((k, v)),
                None => out.push(("1.3.6.1.2.1.1.5.0", "NULL")),
            }
        } else {
            match table.iter().find(|(k, _)| k == oid) {
                Some((k, v)) => out.push((k, v)),
                None => out.push((oid.as_str(), "NULL")),
            }
        }
    }
    Some(tools::encode_snmp_response("public", 0x4E4D, &out))
}

fn oid_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    let pa: Vec<u32> = a.split('.').filter_map(|p| p.parse().ok()).collect();
    let pb: Vec<u32> = b.split('.').filter_map(|p| p.parse().ok()).collect();
    pa.cmp(&pb)
}

fn parse_snmp_request_oids(packet: &[u8]) -> Option<(u8, Vec<String>)> {
    // Minimal BER walk: SEQ { version, community, PDU { id, err, idx, SEQ { SEQ { OID, NULL } } } }
    fn tlv(data: &[u8], offset: usize) -> Option<(u8, usize, usize)> {
        let tag = *data.get(offset)?;
        let first = *data.get(offset + 1)? as usize;
        let (len, header) = if first & 0x80 == 0 {
            (first, 2)
        } else {
            let n = first & 0x7F;
            if n == 0 || n > 2 {
                return None;
            }
            let mut len = 0usize;
            for i in 0..n {
                len = (len << 8) | *data.get(offset + 2 + i)? as usize;
            }
            (len, 2 + n)
        };
        Some((tag, offset + header, offset + header + len))
    }
    let (_, start, _) = tlv(packet, 0)?;
    let mut i = start;
    let (_, _, e) = tlv(packet, i)?;
    i = e; // version
    let (_, cs, ce) = tlv(packet, i)?;
    if &packet[cs..ce] != b"public" {
        return None;
    }
    i = ce;
    let (pdu_type, pdu_start, _) = tlv(packet, i)?;
    let mut j = pdu_start;
    for _ in 0..3 {
        let (_, _, e) = tlv(packet, j)?;
        j = e;
    }
    let (_, list_start, list_end) = tlv(packet, j)?;
    let mut oids = Vec::new();
    let mut k = list_start;
    while k < list_end {
        let (_, vb_start, vb_end) = tlv(packet, k)?;
        let (_, oid_start, oid_end) = tlv(packet, vb_start)?;
        oids.push(tools::decode_oid(&packet[oid_start..oid_end]));
        k = vb_end;
    }
    Some((pdu_type, oids))
}

fn rebind_udp(port: u16) -> UdpSocket {
    for _ in 0..50 {
        if let Ok(socket) = UdpSocket::bind(("127.0.0.1", port)) {
            let _ = socket.set_read_timeout(Some(Duration::from_millis(200)));
            return socket;
        }
        thread::sleep(Duration::from_millis(20));
    }
    // Last resort: ephemeral port (simulator degraded, never panic).
    let socket = UdpSocket::bind("127.0.0.1:0").expect("udp bind");
    let _ = socket.set_read_timeout(Some(Duration::from_millis(200)));
    socket
}
