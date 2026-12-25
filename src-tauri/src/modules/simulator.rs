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

#[derive(Debug, Clone, Serialize)]
pub struct SimulatorInfo {
    pub running: bool,
    pub label: String,
    pub bacnet_port: Option<u16>,
    pub modbus_port: Option<u16>,
    pub bacnet_instance: u32,
    pub scan_range: String,
}

pub struct Simulator {
    stop: Arc<AtomicBool>,
    pub bacnet_port: u16,
    pub modbus_port: u16,
    pub bacnet_instance: u32,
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

        Ok(Simulator {
            stop,
            bacnet_port,
            modbus_port,
            bacnet_instance,
        })
    }

    pub fn info(&self) -> SimulatorInfo {
        SimulatorInfo {
            running: true,
            label: "SIMULATOR / SAMPLE DATA — loopback virtual devices, not a real site".into(),
            bacnet_port: Some(self.bacnet_port),
            modbus_port: Some(self.modbus_port),
            bacnet_instance: self.bacnet_instance,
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
        let value = match property_id {
            77 => "AHU-01 Controller (SIMULATOR)",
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
