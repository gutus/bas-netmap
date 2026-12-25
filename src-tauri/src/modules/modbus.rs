//! Modbus TCP read-only identification (): function 43/14 Read Device
//! Identification (MEI) plus a safe FC03 register read. Exceptions are
//! captured as evidence. No writes, ever.

use serde::Serialize;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpStream};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Default)]
pub struct ModbusDevice {
    pub ip: String,
    pub unit_id: u8,
    pub vendor_name: Option<String>,
    pub product_code: Option<String>,
    pub revision: Option<String>,
    pub vendor_url: Option<String>,
    pub product_name: Option<String>,
    pub model_name: Option<String>,
    pub user_application_name: Option<String>,
    /// First holding registers (40001..) from a safe FC03 read, if answered.
    pub registers: Vec<u16>,
    pub exception: Option<String>,
}

pub fn exception_label(code: u8) -> &'static str {
    match code {
        1 => "Illegal Function",
        2 => "Illegal Data Address",
        3 => "Illegal Data Value",
        4 => "Server Device Failure",
        5 => "Acknowledge",
        6 => "Server Device Busy",
        8 => "Memory Parity Error",
        10 => "Gateway Path Unavailable",
        11 => "Gateway Target Device Failed to Respond",
        _ => "Unknown exception",
    }
}

fn mbap(transaction: u16, unit: u8, pdu: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&transaction.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes()); // protocol id
    frame.extend_from_slice(&((pdu.len() + 1) as u16).to_be_bytes());
    frame.push(unit);
    frame.extend_from_slice(pdu);
    frame
}

/// FC43/14 Read Device Identification, basic stream (objects 0x00-0x02).
pub fn encode_mei_request(transaction: u16, unit: u8) -> Vec<u8> {
    mbap(transaction, unit, &[0x2B, 0x0E, 0x01, 0x00])
}

/// FC03 Read Holding Registers (read-only).
pub fn encode_fc03_request(transaction: u16, unit: u8, address: u16, quantity: u16) -> Vec<u8> {
    let mut pdu = vec![0x03];
    pdu.extend_from_slice(&address.to_be_bytes());
    pdu.extend_from_slice(&quantity.to_be_bytes());
    mbap(transaction, unit, &pdu)
}

/// Parse an MEI response PDU (after MBAP). Returns object id -> value pairs,
/// or an exception description.
pub fn parse_mei_pdu(pdu: &[u8]) -> Result<Vec<(u8, String)>, String> {
    if pdu.is_empty() {
        return Err("Empty Modbus response".into());
    }
    if pdu[0] == 0xAB {
        let code = pdu.get(1).copied().unwrap_or(0);
        return Err(format!("Modbus exception {:02} — {}", code, exception_label(code)));
    }
    if pdu.len() < 7 || pdu[0] != 0x2B || pdu[1] != 0x0E {
        return Err("Not a Read Device Identification response".into());
    }
    // [2] MEI type, [3] read device id code, [4] conformity, [5] more follows,
    // [6] next object id, [7] number of objects, then id/len/value...
    let count = *pdu.get(7).ok_or("Truncated MEI response")? as usize;
    let mut i = 8;
    let mut objects = Vec::new();
    for _ in 0..count {
        let id = *pdu.get(i).ok_or("Truncated MEI object")?;
        let len = *pdu.get(i + 1).ok_or("Truncated MEI object")? as usize;
        let start = i + 2;
        let end = start + len;
        if end > pdu.len() {
            return Err("Truncated MEI object value".into());
        }
        objects.push((id, String::from_utf8_lossy(&pdu[start..end]).trim().to_string()));
        i = end;
    }
    Ok(objects)
}

/// Parse FC03 response PDU into register values, or exception description.
pub fn parse_fc03_pdu(pdu: &[u8]) -> Result<Vec<u16>, String> {
    if pdu.is_empty() {
        return Err("Empty Modbus response".into());
    }
    if pdu[0] == 0x83 {
        let code = pdu.get(1).copied().unwrap_or(0);
        return Err(format!("Modbus exception {:02} — {}", code, exception_label(code)));
    }
    if pdu[0] != 0x03 || pdu.len() < 2 {
        return Err("Not an FC03 response".into());
    }
    let byte_count = pdu[1] as usize;
    if pdu.len() < 2 + byte_count {
        return Err("Truncated FC03 response".into());
    }
    let mut regs = Vec::new();
    let mut i = 2;
    while i + 1 < 2 + byte_count {
        regs.push(u16::from_be_bytes([pdu[i], pdu[i + 1]]));
        i += 2;
    }
    Ok(regs)
}

fn read_frame(stream: &mut TcpStream) -> Result<(u16, Vec<u8>), String> {
    let mut header = [0u8; 7];
    stream.read_exact(&mut header).map_err(|e| e.to_string())?;
    let transaction = u16::from_be_bytes([header[0], header[1]]);
    let protocol = u16::from_be_bytes([header[2], header[3]]);
    let length = u16::from_be_bytes([header[4], header[5]]) as usize;
    if protocol != 0 || length == 0 || length > 1024 {
        return Err("Invalid Modbus MBAP header".into());
    }
    // length includes unit id byte already read in header.
    let mut pdu = vec![0u8; length - 1];
    stream.read_exact(&mut pdu).map_err(|e| e.to_string())?;
    Ok((transaction, pdu))
}

fn transact(stream: &mut TcpStream, frame: &[u8]) -> Result<Vec<u8>, String> {
    let expected = u16::from_be_bytes([frame[0], frame[1]]);
    stream.write_all(frame).map_err(|e| e.to_string())?;
    let _ = stream.flush();
    // Skip stale/mismatched frames (e.g. a late reply to an earlier request
    // on a reused connection) until our transaction answers. Bounded so a
    // chatty peer cannot loop us forever; socket timeout bounds each read.
    for _ in 0..8 {
        let (transaction, pdu) = read_frame(stream)?;
        if transaction == expected {
            return Ok(pdu);
        }
    }
    Err("No Modbus response with matching transaction id".into())
}

fn connect(ip: Ipv4Addr, port: u16, timeout: Duration) -> Option<TcpStream> {
    let addr = std::net::SocketAddr::from((ip, port));
    let stream = TcpStream::connect_timeout(&addr, timeout).ok()?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    Some(stream)
}

/// Identify a Modbus TCP device read-only. Tries unit ids 1 then 255
/// (gateway) for MEI, then a safe FC03 read of 40001-40004.
pub fn identify(ip: Ipv4Addr, port: u16, timeout: Duration) -> Option<ModbusDevice> {
    let mut stream = connect(ip, port, timeout)?;
    let mut device = ModbusDevice {
        ip: ip.to_string(),
        unit_id: 1,
        ..Default::default()
    };
    let mut answered = false;
    for unit in [1u8, 255u8] {
        match transact(&mut stream, &encode_mei_request(0x4E4D, unit)) {
            Ok(pdu) => match parse_mei_pdu(&pdu) {
                Ok(objects) => {
                    answered = true;
                    device.unit_id = unit;
                    for (id, value) in objects {
                        match id {
                            0x00 => device.vendor_name = Some(value),
                            0x01 => device.product_code = Some(value),
                            0x02 => device.revision = Some(value),
                            0x03 => device.vendor_url = Some(value),
                            0x04 => device.product_name = Some(value),
                            0x05 => device.model_name = Some(value),
                            0x06 => device.user_application_name = Some(value),
                            _ => {}
                        }
                    }
                    break;
                }
                Err(e) => {
                    answered = true; // exception still proves Modbus service
                    device.unit_id = unit;
                    device.exception = Some(e);
                    break;
                }
            },
            Err(_) => continue,
        }
    }
    // Safe read-only register sample. Retry on a fresh connection: some
    // devices/gateways (and loaded CI runners) drop or delay the second
    // request on a reused socket after MEI, which previously left
    // registers empty on Windows/macOS while MEI succeeded.
    for attempt in 0..3 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(60));
            match connect(ip, port, timeout) {
                Some(fresh) => stream = fresh,
                None => continue,
            }
        }
        match transact(&mut stream, &encode_fc03_request(0x4E4E, device.unit_id, 0, 4)) {
            Ok(pdu) => match parse_fc03_pdu(&pdu) {
                Ok(regs) if !regs.is_empty() => {
                    answered = true;
                    device.registers = regs;
                    break;
                }
                Ok(_) => continue, // empty reply: retry fresh
                Err(e) => {
                    answered = true;
                    if device.exception.is_none() {
                        device.exception = Some(e);
                    }
                    break;
                }
            },
            Err(_) => continue,
        }
    }
    if answered {
        Some(device)
    } else {
        None
    }
}

/// Probe one unit id read-only (MEI, then FC03). Used by unit scan.
pub fn identify_unit(ip: Ipv4Addr, port: u16, unit: u8, timeout: Duration) -> Option<ModbusDevice> {
    let mut stream = connect(ip, port, timeout)?;
    let mut device = ModbusDevice { ip: ip.to_string(), unit_id: unit, ..Default::default() };
    match transact(&mut stream, &encode_mei_request(0x4E50, unit)) {
        Ok(pdu) => match parse_mei_pdu(&pdu) {
            Ok(objects) => {
                for (id, value) in objects {
                    match id {
                        0x00 => device.vendor_name = Some(value),
                        0x01 => device.product_code = Some(value),
                        0x02 => device.revision = Some(value),
                        0x04 => device.product_name = Some(value),
                        0x05 => device.model_name = Some(value),
                        _ => {}
                    }
                }
                return Some(device);
            }
            Err(e) => { device.exception = Some(e); return Some(device); }
        },
        Err(_) => {}
    }
    let mut stream = connect(ip, port, timeout)?;
    match transact(&mut stream, &encode_fc03_request(0x4E51, unit, 0, 1)) {
        Ok(pdu) => match parse_fc03_pdu(&pdu) {
            Ok(regs) if !regs.is_empty() => { device.registers = regs; Some(device) }
            Ok(_) => None,
            Err(e) => { device.exception = Some(e); Some(device) }
        },
        Err(_) => None,
    }
}

/// Build an MEI response frame (tests).
#[cfg(test)]
pub fn encode_mei_response(transaction: u16, unit: u8, objects: &[(u8, &str)]) -> Vec<u8> {
    let mut pdu = vec![0x2B, 0x0E, 0x0E, 0x01, 0x81, 0x00, 0x00, objects.len() as u8];
    for (id, value) in objects {
        pdu.push(*id);
        pdu.push(value.len() as u8);
        pdu.extend_from_slice(value.as_bytes());
    }
    mbap(transaction, unit, &pdu)
}

#[cfg(test)]
pub fn encode_exception_response(transaction: u16, unit: u8, function: u8, code: u8) -> Vec<u8> {
    mbap(transaction, unit, &[function | 0x80, code])
}

#[cfg(test)]
pub fn encode_fc03_response(transaction: u16, unit: u8, registers: &[u16]) -> Vec<u8> {
    let mut pdu = vec![0x03, (registers.len() * 2) as u8];
    for reg in registers {
        pdu.extend_from_slice(&reg.to_be_bytes());
    }
    mbap(transaction, unit, &pdu)
}

/// Read registers over Modbus TCP (FC03/FC04 only, read-only).
pub fn read_registers_tcp(
    ip: Ipv4Addr,
    port: u16,
    unit: u8,
    function: u8,
    address: u16,
    quantity: u16,
    timeout: Duration,
) -> Result<Vec<u16>, String> {
    if function != 3 && function != 4 {
        return Err("Read-only: only FC03/FC04 allowed".into());
    }
    let mut stream = connect(ip, port, timeout).ok_or("Modbus TCP connect failed")?;
    let mut pdu = vec![function];
    pdu.extend_from_slice(&address.to_be_bytes());
    pdu.extend_from_slice(&quantity.to_be_bytes());
    let frame = mbap(0x4E50, unit, &pdu);
    let resp = transact(&mut stream, &frame)?;
    if resp.first() == Some(&(function | 0x80)) {
        let code = resp.get(1).copied().unwrap_or(0);
        return Err(format!("Modbus exception {:02} — {}", code, exception_label(code)));
    }
    if resp.first() != Some(&function) || resp.len() < 2 {
        return Err("Unexpected Modbus response".into());
    }
    let byte_count = resp[1] as usize;
    let mut regs = Vec::new();
    let mut i = 2;
    while i + 1 < 2 + byte_count && i + 1 < resp.len() {
        regs.push(u16::from_be_bytes([resp[i], resp[i + 1]]));
        i += 2;
    }
    Ok(regs)
}

/// Decode register(s) to an engineering value with scaling.
/// data_type: u16 | i16 | u32 | i32 | f32 (big-endian word order).
pub fn scale_registers(
    regs: &[u16],
    data_type: &str,
    scale: f64,
    offset: f64,
) -> Option<f64> {
    let raw = match data_type {
        "u16" => *regs.first()? as f64,
        "i16" => *regs.first()? as i16 as f64,
        "u32" if regs.len() >= 2 => (((regs[0] as u32) << 16) | regs[1] as u32) as f64,
        "i32" if regs.len() >= 2 => ((((regs[0] as u32) << 16) | regs[1] as u32) as i32) as f64,
        "f32" if regs.len() >= 2 => {
            f32::from_bits(((regs[0] as u32) << 16) | regs[1] as u32) as f64
        }
        _ => return None,
    };
    Some(raw * scale + offset)
}

#[cfg(test)]
mod scaling_tests {
    use super::*;

    #[test]
    fn scaling_types() {
        assert_eq!(scale_registers(&[2304], "u16", 0.1, 0.0), Some(230.4));
        assert_eq!(scale_registers(&[0xFF9C], "i16", 0.1, 0.0), Some(-10.0));
        assert_eq!(scale_registers(&[0, 1000], "u32", 1.0, 0.0), Some(1000.0));
        let bits = 12.8f32.to_bits();
        let regs = [(bits >> 16) as u16, bits as u16];
        assert!((scale_registers(&regs, "f32", 1.0, 0.0).unwrap() - 12.8).abs() < 0.01);
        assert_eq!(scale_registers(&[1], "f32", 1.0, 0.0), None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mei_roundtrip() {
        let frame = encode_mei_response(
            1,
            1,
            &[(0x00, "Simulator Controls"), (0x01, "SIM-VFD-01"), (0x02, "1.0")],
        );
        let objects = parse_mei_pdu(&frame[7..]).unwrap();
        assert_eq!(objects[0].1, "Simulator Controls");
        assert_eq!(objects[1].1, "SIM-VFD-01");
        assert_eq!(objects[2].1, "1.0");
    }

    #[test]
    fn mei_exception() {
        let frame = encode_exception_response(1, 1, 0x2B, 2);
        let err = parse_mei_pdu(&frame[7..]).unwrap_err();
        assert!(err.contains("exception 02"));
        assert!(err.contains("Illegal Data Address"));
    }

    #[test]
    fn fc03_roundtrip_and_exception() {
        let frame = encode_fc03_response(2, 1, &[2304, 126]);
        assert_eq!(parse_fc03_pdu(&frame[7..]).unwrap(), vec![2304, 126]);
        let frame = encode_exception_response(2, 1, 0x03, 2);
        assert!(parse_fc03_pdu(&frame[7..]).unwrap_err().contains("exception 02"));
    }

    #[test]
    fn transact_skips_stale_transaction_frame() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut req = [0u8; 12];
            stream.read_exact(&mut req).unwrap();
            // Stale reply (wrong transaction) then the real FC03 reply,
            // possibly coalesced into one segment.
            let mut out = encode_fc03_response(0x1111, 1, &[9, 9]);
            out.extend_from_slice(&encode_fc03_response(0x4E4E, 1, &[2304, 126, 500, 0]));
            stream.write_all(&out).unwrap();
        });
        let mut stream = connect(Ipv4Addr::LOCALHOST, port, Duration::from_secs(2)).unwrap();
        let pdu = transact(&mut stream, &encode_fc03_request(0x4E4E, 1, 0, 4)).unwrap();
        assert_eq!(parse_fc03_pdu(&pdu).unwrap(), vec![2304, 126, 500, 0]);
        server.join().unwrap();
    }

    #[test]
    fn mei_request_shape() {
        let req = encode_mei_request(0x1234, 1);
        assert_eq!(&req[7..], &[0x2B, 0x0E, 0x01, 0x00]);
    }
}
