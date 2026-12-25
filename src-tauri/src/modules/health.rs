//! Slice 4 health engine: overall 0-100, IP Network + Serial subscores,
//! confidence, deduction waterfall with evidence refs, parameters and
//! per-device health (worst first). Weighted heuristic comparison index,
//! not an absolute standard — weights documented here and in README:
//! duplicate IP 10/device (cap 30), unknown 2 (cap 12), silent serial 14,
//! CRC 5+count (cap 12), exceptions 2+count (cap 8) / IP Modbus 4 (cap 16),
//! timeouts, latency avg>100 =8 / elevated =4, jitter, loss, bus load
//! >75% =8 / >50% =4, weak Wi-Fi 8 / fair 3, no devices 40, token
//! rotation slow, wrong subnet, BACnet no-response, ICMP-blocked note 1.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Default)]
pub struct IpDeviceEvidence {
    pub ip: String,
    pub name: String,
    pub mac: Option<String>,
    pub protocols: Vec<String>,
    pub ping_ms: Option<f64>,
    #[serde(default)]
    pub ping_samples: Vec<Option<f64>>,
    #[serde(default)]
    pub open_ports: Vec<u16>,
    #[serde(default)]
    pub flags: Vec<String>,
    pub bacnet_instance: Option<u32>,
    pub modbus_exception: Option<String>,
    pub health: u32,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SerialDeviceEvidence {
    pub key: String,
    pub name: String,
    pub protocol: String,
    pub health: u32,
    pub frames: u32,
    pub errors: u32,
    pub silent: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct FrameEvidence {
    pub total: u32,
    pub errors: u32,
    pub crc_errors: u32,
    pub framing_errors: u32,
    pub timeouts: u32,
    pub exceptions: u32,
    pub token_frames: u32,
    pub token_rotation_ms: Option<f64>,
    pub bus_load_percent: f64,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Evidence {
    pub interface_kind: String,
    pub wifi_signal_dbm: Option<i32>,
    pub laptop_ip: Option<String>,
    pub gateway: Option<String>,
    pub scan_range: String,
    pub duration_s: f64,
    pub ip_devices: Vec<IpDeviceEvidence>,
    pub serial_devices: Vec<SerialDeviceEvidence>,
    pub frames: FrameEvidence,
    /// Advisor item ids confirmed fixed by retest; their deductions drop.
    #[serde(default)]
    pub resolved_ids: Vec<String>,
    /// Protocols the engineer expects on this network (default none).
    /// Absence is only a finding for an expected protocol.
    #[serde(default)]
    pub expected_protocols: Vec<String>,
    #[serde(default)]
    pub dhcp_servers: Vec<String>,
    #[serde(default)]
    pub gateway_ok: Option<bool>,
    #[serde(default)]
    pub dns_ok: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Deduction {
    pub id: String,
    pub scope: String, // ip | serial
    pub label: String,
    pub points: u32,
    pub evidence: String,
    pub evidence_ref: String, // device ip/key or frame group key
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Parameters {
    pub avg_latency_ms: Option<f64>,
    pub p95_latency_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub loss_percent: Option<f64>,
    pub crc_errors: u32,
    pub framing_errors: u32,
    pub timeouts: u32,
    pub exceptions: u32,
    pub bus_load_percent: f64,
    pub availability_percent: Option<f64>,
    pub wifi_signal_dbm: Option<i32>,
    pub token_rotation_ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceHealth {
    pub key: String,
    pub name: String,
    pub scope: String,
    pub health: u32,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HealthReport {
    pub overall: u32,
    pub label: String,
    pub ip_score: Option<u32>,
    pub serial_score: Option<u32>,
    pub confidence: String,
    pub confidence_percent: u32,
    pub deductions: Vec<Deduction>,
    pub parameters: Parameters,
    pub devices_worst_first: Vec<DeviceHealth>,
    pub disclaimer: String,
}

pub fn score_from_deductions(deductions: &[u32]) -> u32 {
    100u32.saturating_sub(deductions.iter().sum())
}

pub fn percentile(sorted: &[f64], p: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    Some(sorted[idx.min(sorted.len() - 1)])
}

pub fn latency_stats(samples: &[Option<f64>]) -> (Option<f64>, Option<f64>, Option<f64>, Option<f64>) {
    let ok: Vec<f64> = samples.iter().filter_map(|s| *s).collect();
    if samples.is_empty() {
        return (None, None, None, None);
    }
    let loss = (samples.len() - ok.len()) as f64 / samples.len() as f64 * 100.0;
    if ok.is_empty() {
        return (None, None, None, Some(loss));
    }
    let avg = ok.iter().sum::<f64>() / ok.len() as f64;
    let mut sorted = ok.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p95 = percentile(&sorted, 0.95);
    let jitter = if ok.len() > 1 {
        Some(ok.windows(2).map(|w| (w[1] - w[0]).abs()).sum::<f64>() / (ok.len() - 1) as f64)
    } else {
        Some(0.0)
    };
    (Some(avg), p95, jitter, Some(loss))
}

/// Confidence from evidence volume: frames, devices, duration.
pub fn confidence(frame_count: u32, device_count: usize, duration_s: f64) -> (String, u32) {
    let mut pct = 20u32;
    pct += (frame_count / 20).min(35);
    pct += (device_count as u32 * 4).min(25);
    pct += if duration_s >= 300.0 {
        20
    } else if duration_s >= 60.0 {
        14
    } else if duration_s >= 15.0 {
        8
    } else if duration_s > 0.0 {
        4
    } else {
        0
    };
    let pct = pct.min(98);
    let label = if pct >= 75 {
        "High"
    } else if pct >= 45 {
        "Medium"
    } else {
        "Low"
    };
    (label.into(), pct)
}

fn ip_in_cidr(ip: &str, cidr: &str) -> Option<bool> {
    let addr: std::net::Ipv4Addr = ip.parse().ok()?;
    let (base, prefix) = cidr.split_once('/')?;
    let base: std::net::Ipv4Addr = base.trim().parse().ok()?;
    let prefix: u32 = prefix.trim().parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
    Some(u32::from(addr) & mask == u32::from(base) & mask)
}

pub fn compute_health(ev: &Evidence) -> HealthReport {
    let mut deductions: Vec<Deduction> = Vec::new();
    let push = |d: Deduction, deductions: &mut Vec<Deduction>| {
        if !ev.resolved_ids.contains(&d.id) {
            deductions.push(d);
        }
    };

    // ---- IP scope
    let duplicates: Vec<&IpDeviceEvidence> = ev
        .ip_devices
        .iter()
        .filter(|d| d.flags.iter().any(|f| f == "duplicate-ip"))
        .collect();
    for d in &duplicates {
        push(
            Deduction {
                id: format!("duplicate-ip-{}", d.ip),
                scope: "ip".into(),
                label: format!("Duplicate IP {}", d.ip),
                points: 10,
                evidence: format!("{} answered with more than one MAC", d.ip),
                evidence_ref: d.ip.clone(),
            },
            &mut deductions,
        );
    }
    let unknown: Vec<&IpDeviceEvidence> = ev
        .ip_devices
        .iter()
        .filter(|d| d.flags.iter().any(|f| f == "unknown"))
        .collect();
    if !unknown.is_empty() {
        push(
            Deduction {
                id: "unknown-devices".into(),
                scope: "ip".into(),
                label: format!("{} device(s) not yet identified", unknown.len()),
                points: (2 * unknown.len() as u32).min(12),
                evidence: unknown.iter().map(|d| d.ip.as_str()).collect::<Vec<_>>().join(", "),
                evidence_ref: "unknown-devices".into(),
            },
            &mut deductions,
        );
    }
    for d in ev.ip_devices.iter().filter(|d| d.modbus_exception.is_some()) {
        push(
            Deduction {
                id: format!("modbus-exception-{}", d.ip),
                scope: "ip".into(),
                label: format!("Modbus exception {}", d.name),
                points: 4,
                evidence: d.modbus_exception.clone().unwrap_or_default(),
                evidence_ref: format!("ip-modbus-{}", d.ip),
            },
            &mut deductions,
        );
    }
    // Wrong subnet: device outside scan range, or laptop outside scan range.
    for d in &ev.ip_devices {
        if ip_in_cidr(&d.ip, &ev.scan_range) == Some(false) {
            push(
                Deduction {
                    id: format!("wrong-subnet-{}", d.ip),
                    scope: "ip".into(),
                    label: format!("Wrong subnet {}", d.ip),
                    points: 6,
                    evidence: format!("{} outside scan range {}", d.ip, ev.scan_range),
                    evidence_ref: d.ip.clone(),
                },
                &mut deductions,
            );
        }
    }
    if let Some(laptop) = &ev.laptop_ip {
        if !ev.scan_range.is_empty() && ip_in_cidr(laptop, &ev.scan_range) == Some(false) {
            push(
                Deduction {
                    id: "wrong-subnet-laptop".into(),
                    scope: "ip".into(),
                    label: "Laptop IP outside scan subnet".into(),
                    points: 10,
                    evidence: format!("laptop {laptop} not in {}", ev.scan_range),
                    evidence_ref: laptop.clone(),
                },
                &mut deductions,
            );
        }
    }
    // BACnet no-response: IP devices found but none BACnet (and not simulator loopback-only modbus).
    let has_bacnet = ev.ip_devices.iter().any(|d| d.bacnet_instance.is_some());
    if ev.expected_protocols.iter().any(|p| p == "bacnet-ip") && !ev.ip_devices.is_empty() && !has_bacnet {
        push(
            Deduction {
                id: "bacnet-no-response".into(),
                scope: "ip".into(),
                label: "No BACnet/IP response".into(),
                points: 6,
                evidence: format!(
                    "{} IP device(s) found, 0 answered Who-Is",
                    ev.ip_devices.len()
                ),
                evidence_ref: "bacnet".into(),
            },
            &mut deductions,
        );
    }
    if ev.dhcp_servers.len() > 1 {
        push(Deduction { id: "rogue-dhcp".into(), scope: "ip".into(), label: "Multiple DHCP servers answering".into(), points: 8, evidence: ev.dhcp_servers.join(", "), evidence_ref: "dhcp".into() }, &mut deductions);
    }
    if ev.gateway_ok == Some(false) {
        push(Deduction { id: "gateway-unreachable".into(), scope: "ip".into(), label: "Gateway unreachable".into(), points: 8, evidence: format!("gateway {} did not answer", ev.gateway.clone().unwrap_or_default()), evidence_ref: "gateway".into() }, &mut deductions);
    }
    if ev.dns_ok == Some(false) {
        push(Deduction { id: "dns-failure".into(), scope: "ip".into(), label: "DNS resolution failing".into(), points: 4, evidence: "Name resolution test failed".into(), evidence_ref: "dns".into() }, &mut deductions);
    }
    let stale: Vec<&IpDeviceEvidence> = ev.ip_devices.iter().filter(|d| d.flags.iter().any(|f| f == "stale" || f == "offline")).collect();
    if !stale.is_empty() {
        push(Deduction { id: "stale-devices".into(), scope: "ip".into(), label: format!("{} stale/offline device(s)", stale.len()), points: (3 * stale.len() as u32).min(12), evidence: stale.iter().map(|d| d.ip.as_str()).collect::<Vec<_>>().join(", "), evidence_ref: "stale".into() }, &mut deductions);
    }
    let icmp_blocked: Vec<&IpDeviceEvidence> = ev
        .ip_devices
        .iter()
        .filter(|d| {
            d.ping_ms.is_none() && (!d.open_ports.is_empty() || d.bacnet_instance.is_some())
        })
        .collect();
    if !icmp_blocked.is_empty() {
        push(
            Deduction {
                id: "icmp-blocked".into(),
                scope: "ip".into(),
                label: "ICMP blocked (device alive via BACnet/TCP)".into(),
                points: 1,
                evidence: icmp_blocked.iter().map(|d| d.ip.as_str()).collect::<Vec<_>>().join(", "),
                evidence_ref: icmp_blocked[0].ip.clone(),
            },
            &mut deductions,
        );
    }
    if ev.interface_kind == "wifi" {
        if let Some(dbm) = ev.wifi_signal_dbm {
            if dbm < -75 {
                push(Deduction { id: "wifi-weak".into(), scope: "ip".into(), label: "Weak Wi-Fi signal".into(), points: 8, evidence: format!("{dbm} dBm"), evidence_ref: "wifi".into() }, &mut deductions);
            } else if dbm < -65 {
                push(Deduction { id: "wifi-fair".into(), scope: "ip".into(), label: "Fair Wi-Fi signal".into(), points: 3, evidence: format!("{dbm} dBm"), evidence_ref: "wifi".into() }, &mut deductions);
            }
        }
        // Possible client isolation: Wi-Fi scan found nothing / only gateway.
        if ev.ip_devices.len() <= 1 && ev.duration_s > 0.0 {
            push(
                Deduction {
                    id: "wifi-isolation".into(),
                    scope: "ip".into(),
                    label: "Possible Wi-Fi client isolation".into(),
                    points: 6,
                    evidence: "Wi-Fi scan found ≤1 device — AP may isolate clients or block broadcast".into(),
                    evidence_ref: "wifi".into(),
                },
                &mut deductions,
            );
        }
    }

    // Latency / jitter / loss from ping samples (fallback device ping_ms).
    let mut samples: Vec<Option<f64>> = ev
        .ip_devices
        .iter()
        .flat_map(|d| {
            if d.ping_samples.is_empty() {
                vec![d.ping_ms]
            } else {
                d.ping_samples.clone()
            }
        })
        .collect();
    if ev.ip_devices.is_empty() {
        samples.clear();
    }
    let (avg, p95, jitter, loss) = latency_stats(&samples);
    if let Some(avg) = avg {
        if avg > 100.0 {
            push(Deduction { id: "latency-high".into(), scope: "ip".into(), label: "High average latency".into(), points: 8, evidence: format!("avg {avg:.0} ms · p95 {:.0} ms", p95.unwrap_or(avg)), evidence_ref: "latency".into() }, &mut deductions);
        } else if avg > 40.0 || p95.map(|p| p > 200.0).unwrap_or(false) {
            push(Deduction { id: "latency-elevated".into(), scope: "ip".into(), label: "Elevated latency".into(), points: 4, evidence: format!("avg {avg:.0} ms · p95 {:.0} ms", p95.unwrap_or(avg)), evidence_ref: "latency".into() }, &mut deductions);
        }
    }
    if let Some(j) = jitter {
        if j > 30.0 {
            push(Deduction { id: "jitter-high".into(), scope: "ip".into(), label: "High jitter".into(), points: 4, evidence: format!("jitter ±{j:.0} ms"), evidence_ref: "latency".into() }, &mut deductions);
        }
    }
    if let Some(l) = loss {
        if l > 10.0 && samples.len() >= 5 {
            push(Deduction { id: "loss-high".into(), scope: "ip".into(), label: "Packet loss".into(), points: 6, evidence: format!("{l:.0}% of {} pings lost", samples.len()), evidence_ref: "latency".into() }, &mut deductions);
        }
    }
    if ev.ip_devices.is_empty() && ev.serial_devices.is_empty() && ev.duration_s > 0.0 {
        push(Deduction { id: "no-devices".into(), scope: "ip".into(), label: "No devices found".into(), points: 40, evidence: "Scan/capture answered nothing".into(), evidence_ref: "scan".into() }, &mut deductions);
    }

    // ---- Serial scope (per-device where known, else frame totals)
    for d in &ev.serial_devices {
        if d.silent {
            push(
                Deduction {
                    id: format!("silent-{}", d.key),
                    scope: "serial".into(),
                    label: format!("{} silent", d.name),
                    points: 14,
                    evidence: format!("{} frames, 0 responses", d.frames),
                    evidence_ref: format!("rtu-timeout-{}", d.key.trim_start_matches("rtu-")),
                },
                &mut deductions,
            );
        }
    }
    if ev.frames.crc_errors > 0 {
        let pts = (5 + ev.frames.crc_errors).min(12);
        push(Deduction { id: "crc-errors".into(), scope: "serial".into(), label: "CRC errors".into(), points: pts, evidence: format!("{} corrupted frame(s)", ev.frames.crc_errors), evidence_ref: "crc".into() }, &mut deductions);
    }
    if ev.frames.framing_errors > 0 {
        let pts = (2 + ev.frames.framing_errors).min(8);
        push(Deduction { id: "framing-errors".into(), scope: "serial".into(), label: "Framing errors".into(), points: pts, evidence: format!("{} framing error(s) — baud/parity mismatch likely", ev.frames.framing_errors), evidence_ref: "framing".into() }, &mut deductions);
    }
    if ev.frames.exceptions > 0 && ev.serial_devices.iter().all(|d| !d.silent) {
        // Serial exceptions (IP Modbus exceptions already deducted per device;
        // frame exceptions here are serial-sourced by construction in UI).
        let pts = (2 + ev.frames.exceptions).min(8);
        push(Deduction { id: "serial-exceptions".into(), scope: "serial".into(), label: "Serial exception responses".into(), points: pts, evidence: format!("{} exception response(s)", ev.frames.exceptions), evidence_ref: "exception".into() }, &mut deductions);
    }
    let load = ev.frames.bus_load_percent;
    if load > 50.0 {
        let pts = if load > 75.0 { 8 } else { 4 };
        push(Deduction { id: "bus-load".into(), scope: "serial".into(), label: "RS-485 bus load high".into(), points: pts, evidence: format!("{load:.0}% bus load"), evidence_ref: "bus-load".into() }, &mut deductions);
    }
    if let Some(rot) = ev.frames.token_rotation_ms {
        if rot > 2000.0 {
            push(Deduction { id: "token-rotation".into(), scope: "serial".into(), label: "MS/TP token rotation slow".into(), points: 5, evidence: format!("avg rotation {rot:.0} ms"), evidence_ref: "mstp-token".into() }, &mut deductions);
        } else if rot > 1000.0 {
            push(Deduction { id: "token-rotation".into(), scope: "serial".into(), label: "MS/TP token rotation elevated".into(), points: 2, evidence: format!("avg rotation {rot:.0} ms"), evidence_ref: "mstp-token".into() }, &mut deductions);
        }
    }

    deductions.sort_by(|a, b| b.points.cmp(&a.points).then(a.label.cmp(&b.label)));
    let ip_points: u32 = deductions.iter().filter(|d| d.scope == "ip").map(|d| d.points).sum();
    let ser_points: u32 = deductions.iter().filter(|d| d.scope == "serial").map(|d| d.points).sum();
    let has_ip = !ev.ip_devices.is_empty() || ev.duration_s > 0.0;
    let has_serial = !ev.serial_devices.is_empty() || ev.frames.total > 0;
    let ip_score = if has_ip { Some(100u32.saturating_sub(ip_points)) } else { None };
    let serial_score = if has_serial { Some(100u32.saturating_sub(ser_points)) } else { None };
    let overall = score_from_deductions(
        &deductions.iter().map(|d| d.points).collect::<Vec<_>>(),
    );
    let label = if overall >= 85 {
        "GOOD"
    } else if overall >= 65 {
        "FAIR"
    } else if overall >= 40 {
        "POOR"
    } else {
        "CRITICAL"
    }
    .to_string();
    let device_count = ev.ip_devices.len() + ev.serial_devices.len();
    let (conf_label, conf_pct) = confidence(ev.frames.total, device_count, ev.duration_s);
    let alive = ev.ip_devices.iter().filter(|d| d.ping_ms.is_some() || !d.open_ports.is_empty() || d.bacnet_instance.is_some()).count()
        + ev.serial_devices.iter().filter(|d| !d.silent).count();
    let availability = if device_count > 0 {
        Some(alive as f64 / device_count as f64 * 100.0)
    } else {
        None
    };
    let mut devices: Vec<DeviceHealth> = ev
        .ip_devices
        .iter()
        .map(|d| DeviceHealth {
            key: d.ip.clone(),
            name: d.name.clone(),
            scope: "ip".into(),
            health: d.health,
            detail: format!(
                "{}{}",
                d.ip,
                if d.flags.is_empty() { String::new() } else { format!(" · {}", d.flags.join(", ")) }
            ),
        })
        .chain(ev.serial_devices.iter().map(|d| DeviceHealth {
            key: d.key.clone(),
            name: d.name.clone(),
            scope: "serial".into(),
            health: d.health,
            detail: format!("{} · {} frames · {} errors{}", d.protocol, d.frames, d.errors, if d.silent { " · SILENT" } else { "" }),
        }))
        .collect();
    devices.sort_by_key(|d| d.health);

    HealthReport {
        overall,
        label,
        ip_score,
        serial_score,
        confidence: conf_label,
        confidence_percent: conf_pct,
        deductions,
        parameters: Parameters {
            avg_latency_ms: avg,
            p95_latency_ms: p95,
            jitter_ms: jitter,
            loss_percent: loss,
            crc_errors: ev.frames.crc_errors,
            framing_errors: ev.frames.framing_errors,
            timeouts: ev.frames.timeouts,
            exceptions: ev.frames.exceptions,
            bus_load_percent: load,
            availability_percent: availability,
            wifi_signal_dbm: ev.wifi_signal_dbm,
            token_rotation_ms: ev.frames.token_rotation_ms,
        },
        devices_worst_first: devices,
        disclaimer: "Weighted heuristic index for before/after and visit-to-visit comparison on the same site — not an absolute standard.".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_evidence() -> Evidence {
        Evidence {
            interface_kind: "ethernet".into(),
            scan_range: "192.168.1.0/24".into(),
            duration_s: 120.0,
            ip_devices: vec![
                IpDeviceEvidence { ip: "192.168.1.21".into(), name: "AHU-01".into(), ping_ms: Some(10.0), bacnet_instance: Some(2101), health: 96, ..Default::default() },
                IpDeviceEvidence { ip: "192.168.1.31".into(), name: "VFD".into(), ping_ms: Some(12.0), modbus_exception: Some("exception 02".into()), health: 71, ..Default::default() },
                IpDeviceEvidence { ip: "192.168.1.77".into(), name: "Unknown".into(), ping_ms: Some(14.0), flags: vec!["unknown".into()], health: 25, ..Default::default() },
            ],
            serial_devices: vec![SerialDeviceEvidence { key: "rtu-9".into(), name: "Slave 9".into(), protocol: "Modbus RTU".into(), health: 0, frames: 14, errors: 14, silent: true }],
            frames: FrameEvidence { total: 1284, errors: 17, crc_errors: 3, timeouts: 14, bus_load_percent: 38.0, ..Default::default() },
            ..Default::default()
        }
    }

    #[test]
    fn approved_sample_scores_72() {
        assert_eq!(score_from_deductions(&[14, 8, 4, 2]), 72);
        assert_eq!(score_from_deductions(&[]), 100);
    }

    #[test]
    fn waterfall_and_subscores() {
        let r = compute_health(&sample_evidence());
        // silent 14 + crc 8 + modbus exc 4 + unknown 2 = 28 (approved sample)
        assert_eq!(r.overall, 72);
        assert_eq!(r.ip_score, Some(94));
        assert_eq!(r.serial_score, Some(78));
        assert_eq!(r.deductions[0].label, "Slave 9 silent");
        assert_eq!(r.devices_worst_first[0].name, "Slave 9");
        assert_eq!(r.confidence, "High");
    }

    #[test]
    fn resolved_deductions_drop() {
        let mut ev = sample_evidence();
        ev.resolved_ids = vec!["silent-rtu-9".into()];
        assert_eq!(compute_health(&ev).overall, 86);
    }

    #[test]
    fn latency_stats_math() {
        let (avg, p95, jitter, loss) =
            latency_stats(&[Some(10.0), Some(20.0), None, Some(30.0)]);
        assert_eq!(avg, Some(20.0));
        assert_eq!(p95, Some(30.0));
        assert_eq!(jitter, Some(10.0));
        assert_eq!(loss, Some(25.0));
    }

    #[test]
    fn confidence_scales() {
        assert_eq!(confidence(0, 0, 0.0).0, "Low");
        assert_eq!(confidence(2000, 20, 600.0).0, "High");
    }

    #[test]
    fn no_bacnet_advice_unless_expected() {
        let mut ev = sample_evidence();
        ev.ip_devices[0].bacnet_instance = None;
        assert!(!compute_health(&ev).deductions.iter().any(|d| d.id == "bacnet-no-response"));
        ev.expected_protocols = vec!["bacnet-ip".into()];
        assert!(compute_health(&ev).deductions.iter().any(|d| d.id == "bacnet-no-response"));
    }

    #[test]
    fn unknown_devices_grouped_one_deduction() {
        let mut ev = sample_evidence();
        for i in 0..4 {
            ev.ip_devices.push(IpDeviceEvidence { ip: format!("192.168.1.{}", 80 + i), flags: vec!["unknown".into()], ..Default::default() });
        }
        let r = compute_health(&ev);
        assert_eq!(r.deductions.iter().filter(|d| d.id == "unknown-devices").count(), 1);
    }

    #[test]
    fn wrong_subnet_and_wifi_rules() {
        let mut ev = sample_evidence();
        ev.interface_kind = "wifi".into();
        ev.wifi_signal_dbm = Some(-80);
        ev.laptop_ip = Some("10.0.0.5".into());
        let r = compute_health(&ev);
        assert!(r.deductions.iter().any(|d| d.id == "wifi-weak"));
        assert!(r.deductions.iter().any(|d| d.id == "wrong-subnet-laptop"));
    }
}
