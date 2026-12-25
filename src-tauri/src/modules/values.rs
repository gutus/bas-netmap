//! Slice 4 read live values (strictly read-only): BACnet ReadProperty
//! present-value/units/object-name, Modbus TCP register polling with
//! scaling/units, Modbus RTU active-read poll. No writes anywhere.

use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::time::Duration;

#[derive(Debug, Clone, Deserialize)]
pub struct LiveValueRequest {
    pub kind: String, // bacnet | modbus-tcp | modbus-rtu | simulator
    pub ip: Option<String>,
    pub port: u16,
    pub bacnet_object_type: u32,
    pub bacnet_instance: u32,
    pub modbus_unit: u8,
    pub modbus_function: u8,
    pub modbus_address: u16,
    pub modbus_quantity: u16,
    pub data_type: String,
    pub scale: f64,
    pub offset: f64,
    pub unit: String,
    pub label: String,
    pub serial_port: Option<String>,
    pub baud: u32,
    pub format: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct LiveValue {
    pub label: String,
    pub value: String,
    pub numeric: Option<f64>,
    pub unit: String,
    pub status: String,
    pub raw: String,
    pub simulator: bool,
}

pub fn read_live_value(req: &LiveValueRequest) -> Result<LiveValue, String> {
    let timeout = Duration::from_millis(1500);
    match req.kind.as_str() {
        "bacnet" => {
            let ip: Ipv4Addr = req
                .ip
                .as_deref()
                .ok_or("BACnet device IP required")?
                .parse()
                .map_err(|_| "Invalid BACnet device IP".to_string())?;
            let pv = super::bacnet::read_property_value(
                ip,
                req.port,
                req.bacnet_object_type,
                req.bacnet_instance,
                85, // present-value
                0x31,
                timeout,
            )
            .ok_or("No BACnet present-value response (check object type/instance, port, BBMD)")?;
            let units = super::bacnet::read_property_value(
                ip,
                req.port,
                req.bacnet_object_type,
                req.bacnet_instance,
                117, // units
                0x32,
                timeout,
            )
            .and_then(|v| v.as_f64())
            .map(|c| super::bacnet::units_label(c as u32))
            .unwrap_or_else(|| req.unit.clone());
            let name = super::bacnet::read_property_value(
                ip,
                req.port,
                req.bacnet_object_type,
                req.bacnet_instance,
                77, // object-name
                0x33,
                timeout,
            )
            .map(|v| v.display());
            Ok(LiveValue {
                label: name.unwrap_or_else(|| req.label.clone()),
                value: pv.display(),
                numeric: pv.as_f64(),
                unit: units,
                status: "OK · BACnet ReadProperty present-value (read-only)".into(),
                raw: format!("object {}:{} present-value", req.bacnet_object_type, req.bacnet_instance),
                simulator: false,
            })
        }
        "modbus-tcp" => {
            let ip: Ipv4Addr = req
                .ip
                .as_deref()
                .ok_or("Modbus device IP required")?
                .parse()
                .map_err(|_| "Invalid Modbus device IP".to_string())?;
            let regs = super::modbus::read_registers_tcp(
                ip,
                req.port,
                req.modbus_unit,
                req.modbus_function,
                req.modbus_address,
                req.modbus_quantity.max(1),
                timeout,
            )?;
            let scaled = super::modbus::scale_registers(&regs, &req.data_type, req.scale, req.offset)
                .ok_or("Register decode failed — check data type / quantity")?;
            Ok(LiveValue {
                label: req.label.clone(),
                value: format!("{scaled:.2}"),
                numeric: Some(scaled),
                unit: req.unit.clone(),
                status: format!(
                    "OK · Modbus TCP FC{:02} unit {} addr {} (read-only)",
                    req.modbus_function, req.modbus_unit, req.modbus_address
                ),
                raw: format!("registers {regs:?} · {} ×{} +{}", req.data_type, req.scale, req.offset),
                simulator: false,
            })
        }
        "modbus-rtu" => {
            let port = req.serial_port.as_deref().ok_or("Serial port required")?;
            if port == "simulator" {
                return Ok(simulator_value(req));
            }
            let regs = super::serial::modbus_rtu_read(
                port,
                req.baud,
                &req.format,
                req.modbus_unit,
                req.modbus_function,
                req.modbus_address,
                req.modbus_quantity.max(1),
                timeout,
            )?;
            let scaled = super::modbus::scale_registers(&regs, &req.data_type, req.scale, req.offset)
                .ok_or("Register decode failed — check data type / quantity")?;
            Ok(LiveValue {
                label: req.label.clone(),
                value: format!("{scaled:.2}"),
                numeric: Some(scaled),
                unit: req.unit.clone(),
                status: format!(
                    "OK · Modbus RTU active-read FC{:02} slave {} (transmits read poll only)",
                    req.modbus_function, req.modbus_unit
                ),
                raw: format!("registers {regs:?} · {} ×{} +{}", req.data_type, req.scale, req.offset),
                simulator: false,
            })
        }
        "simulator" => Ok(simulator_value(req)),
        other => Err(format!("Unknown live-value kind: {other}")),
    }
}

fn simulator_value(req: &LiveValueRequest) -> LiveValue {
    // Deterministic-ish sample from the virtual bus values (labelled SIM).
    let (value, unit) = if req.label.to_lowercase().contains("temp") || req.kind == "bacnet" {
        (12.8, "°C")
    } else {
        (230.4, "V")
    };
    LiveValue {
        label: format!("{} (SIMULATOR)", req.label),
        value: format!("{value:.1}"),
        numeric: Some(value),
        unit: if req.unit.is_empty() { unit.into() } else { req.unit.clone() },
        status: "SIMULATOR sample value — not a real device".into(),
        raw: "simulator responder".into(),
        simulator: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(kind: &str) -> LiveValueRequest {
        LiveValueRequest {
            kind: kind.into(),
            ip: None,
            port: 47808,
            bacnet_object_type: 0,
            bacnet_instance: 1,
            modbus_unit: 1,
            modbus_function: 3,
            modbus_address: 100,
            modbus_quantity: 2,
            data_type: "u16".into(),
            scale: 0.1,
            offset: 0.0,
            unit: "°C".into(),
            label: "Supply air temp".into(),
            serial_port: None,
            baud: 9600,
            format: "8N1".into(),
        }
    }

    #[test]
    fn simulator_value_labelled() {
        let v = read_live_value(&req("simulator")).unwrap();
        assert!(v.simulator);
        assert!(v.label.contains("SIMULATOR"));
    }

    #[test]
    fn write_functions_rejected() {
        let mut r = req("modbus-tcp");
        r.ip = Some("127.0.0.1".into());
        r.modbus_function = 6; // write single register — must never send
        assert!(read_live_value(&r).is_err());
    }
}
