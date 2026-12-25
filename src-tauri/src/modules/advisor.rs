//! Slice 4 advisor engine: prioritized checklist from evidence with exact
//! checks in order, evidence links, estimated gain, targeted retest, and
//! watch-mode alert evaluation. Read-only probes only.

use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::time::Duration;

use super::health::{compute_health, Deduction, Evidence, HealthReport};
use super::netutil::ping_once;

#[derive(Debug, Clone, Serialize)]
pub struct AdvisorItem {
    pub id: String,
    pub priority: String, // CRITICAL | HIGH | MEDIUM | LOW
    pub title: String,
    pub checks: Vec<String>,
    pub evidence: String,
    pub evidence_ref: String,
    pub evidence_kind: String, // frame | device | system
    pub gain: u32,
    pub retest_kind: String, // ip-device | serial-device | scan | capture | none
    pub retest_target: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Analysis {
    pub health: HealthReport,
    pub advisor: Vec<AdvisorItem>,
    pub estimated_gain: u32,
}

fn priority_rank(p: &str) -> u8 {
    match p {
        "CRITICAL" => 0,
        "HIGH" => 1,
        "MEDIUM" => 2,
        _ => 3,
    }
}

fn item_for(d: &Deduction) -> AdvisorItem {
    let (priority, title, checks, kind, retest_kind): (&str, String, Vec<&str>, &str, &str) =
        if d.id.starts_with("duplicate-ip-") {
            ("CRITICAL", format!("Resolve {}", d.label), vec![
                "Identify both devices sharing the address (MACs in evidence)",
                "Disconnect one device and ping the address — confirm who answers",
                "Re-address one device to a free IP (IP tools → free-IP suggestion)",
                "Update drawings/IP schedule, then retest",
            ], "device", "ip-device")
        } else if d.id.starts_with("silent-") {
            ("CRITICAL", format!("{} — restore communication", d.label), vec![
                "Check device power and status LED",
                "Verify slave ID / MS/TP MAC matches the poll list",
                "Verify baud rate and parity/format match the bus",
                "Check A/B polarity (swap test if unsure) and cable continuity",
                "Test the device alone on a short cable, then retest",
            ], "frame", "serial-device")
        } else if d.id == "crc-errors" || d.id == "framing-errors" {
            ("CRITICAL", "Fix serial signal integrity".into(), vec![
                "120Ω termination at both bus ends only",
                "Short stubs (drops) off the trunk",
                "Shield grounded at one end only",
                "Separate RS-485 from VFD power cables; check baud/parity match",
                "Retest with a fresh capture window",
            ], "frame", "capture")
        } else if d.id.contains("exception") {
            ("HIGH", format!("Resolve {}", d.label), vec![
                "Verify register map and offset (40001 vs 0-based) in the vendor manual",
                "Verify unit/slave ID and function code support",
                "Check the register is readable (not write-only)",
                "Retest the read",
            ], "frame", "ip-device")
        } else if d.id.starts_with("unknown-") {
            ("HIGH", format!("Identify {}", d.label), vec![
                "Trace the switch port (SNMP/LLDP or cable trace)",
                "Check for IP conflict with a known device",
                "Disconnect test in a safe window and watch what stops",
                "Record owner/purpose or remove from the BAS network",
            ], "frame", "ip-device")
        } else if d.id == "bacnet-no-response" {
            ("HIGH", "BACnet/IP devices not answering Who-Is".into(), vec![
                "Confirm BACnet/IP UDP port (47808) and BBMD/foreign-device setup if routed",
                "Check laptop profile is Private (Windows) and firewall allows UDP replies",
                "On Wi-Fi/VPN, broadcast may be blocked — try wired Ethernet or unicast Who-Is",
                "Verify a known controller is powered and on this subnet, then rescan",
            ], "system", "scan")
        } else if d.id.starts_with("wrong-subnet") {
            ("HIGH", format!("Fix addressing: {}", d.label), vec![
                "Compare laptop IP/subnet with the BAS network schedule",
                "Set laptop IP inside the BAS subnet (Safe Apply + Auto-Restore)",
                "Check gateway/subnet mask on the device",
                "Rescan",
            ], "device", "scan")
        } else if d.id == "wifi-weak" || d.id == "wifi-fair" || d.id == "wifi-isolation" {
            ("HIGH", "Improve Wi-Fi link for scanning".into(), vec![
                "Move closer to the AP / check signal (target better than −65 dBm)",
                "Ask IT whether client isolation is enabled on this SSID",
                "Prefer wired Ethernet for a complete, reliable scan",
                "Rescan and compare device count",
            ], "system", "scan")
        } else if d.id == "bus-load" {
            ("MEDIUM", "Reduce RS-485 bus load".into(), vec![
                "Increase poll interval",
                "Read fewer registers per poll / block reads",
                "Split the bus or raise baud rate if all devices support it",
                "Retest load with a capture window",
            ], "system", "capture")
        } else if d.id == "token-rotation" {
            ("MEDIUM", "MS/TP token rotation is slow".into(), vec![
                "Check for a device holding the token (long APDU / retries)",
                "Verify Max_Info_Frames and baud rate are consistent",
                "Look for CRC errors causing token loss",
                "Retest rotation in a capture window",
            ], "frame", "capture")
        } else if d.id.starts_with("latency") || d.id == "jitter-high" || d.id == "loss-high" {
            ("MEDIUM", "Investigate latency / jitter / loss".into(), vec![
                "Check switch port error counters and duplex settings",
                "Check cable quality and Wi-Fi signal if wireless",
                "Look for a busy/failing device flooding the network",
                "Re-measure with Ping after fixes",
            ], "system", "ip-device")
        } else if d.id == "no-devices" {
            ("CRITICAL", "No devices found — restore basic connectivity".into(), vec![
                "Check cable/link lights or Wi-Fi association",
                "Verify laptop IP/subnet matches the BAS network",
                "Set network profile Private (Windows)",
                "Check Wi-Fi client isolation; widen scan range; rescan",
            ], "system", "scan")
        } else if d.id == "icmp-blocked" {
            ("LOW", "Ping blocked but device alive".into(), vec![
                "Note as firewall policy, not a fault",
                "Allow ICMP for troubleshooting if policy permits",
            ], "device", "ip-device")
        } else {
            ("MEDIUM", d.label.clone(), vec!["Inspect the evidence frame/device", "Fix, then retest"], "system", "none")
        };
    AdvisorItem {
        id: d.id.clone(),
        priority: priority.into(),
        title,
        checks: checks.iter().map(|s| s.to_string()).collect(),
        evidence: d.evidence.clone(),
        evidence_ref: d.evidence_ref.clone(),
        evidence_kind: kind.into(),
        gain: d.points,
        retest_kind: retest_kind.into(),
        retest_target: d.evidence_ref.clone(),
    }
}

pub fn analyze(ev: &Evidence) -> Analysis {
    let health = compute_health(ev);
    let mut advisor: Vec<AdvisorItem> = health.deductions.iter().map(item_for).collect();
    advisor.sort_by(|a, b| {
        priority_rank(&a.priority)
            .cmp(&priority_rank(&b.priority))
            .then(b.gain.cmp(&a.gain))
    });
    let estimated_gain = advisor.iter().map(|a| a.gain).sum();
    Analysis { health, advisor, estimated_gain }
}

// ---------------------------------------------------------------- retest

#[derive(Debug, Clone, Deserialize)]
pub struct RetestRequest {
    pub items: Vec<RetestItem>,
    pub bacnet_port: u16,
    pub modbus_port: u16,
    pub simulator: bool,
    /// Simulator faults still active (empty = fixed in simulator).
    #[serde(default)]
    pub simulator_faults: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RetestItem {
    pub id: String,
    pub retest_kind: String,
    pub retest_target: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RetestResult {
    pub id: String,
    pub resolved: bool,
    pub detail: String,
}

/// Re-poll only the ticked (fixed) items. IP: ping + TCP/BACnet/Modbus
/// probe of that device. Serial simulator: virtual bus cycle without the
/// fault. Real serial: caller runs a listen window / active-read capture
/// and re-analyzes; here serial-device items without simulator return
/// "needs capture window" unresolved so health is never faked.
pub fn retest(req: &RetestRequest) -> Vec<RetestResult> {
    req.items
        .iter()
        .map(|item| {
            let fault_active = |key: &str| req.simulator_faults.iter().any(|f| f == key);
            match item.retest_kind.as_str() {
                "ip-device" => {
                    if item.id.starts_with("unknown-") {
                        // Resolved when the device now identifies itself.
                        if req.simulator {
                            return RetestResult {
                                id: item.id.clone(),
                                resolved: !fault_active("unknown"),
                                detail: if fault_active("unknown") {
                                    "Simulator: unknown device still unidentified".into()
                                } else {
                                    "Simulator: device identified / removed".into()
                                },
                            };
                        }
                    }
                    if item.id.contains("exception") && req.simulator {
                        return RetestResult {
                            id: item.id.clone(),
                            resolved: !fault_active("vfdException"),
                            detail: if fault_active("vfdException") {
                                "Simulator: exception still returned".into()
                            } else {
                                "Simulator: register read OK".into()
                            },
                        };
                    }
                    let ip_str = item
                        .retest_target
                        .trim_start_matches("ip-unknown-")
                        .trim_start_matches("ip-modbus-")
                        .to_string();
                    match ip_str.parse::<Ipv4Addr>() {
                        Ok(ip) => {
                            let ping = ping_once(ip, Duration::from_millis(1000));
                            let bacnet = super::bacnet::who_is_collect(
                                None,
                                &[ip],
                                req.bacnet_port,
                                Duration::from_millis(700),
                            );
                            let modbus = super::modbus::identify(
                                ip,
                                req.modbus_port,
                                Duration::from_millis(700),
                            );
                            let identified = !bacnet.is_empty()
                                || modbus.as_ref().map(|m| m.exception.is_none()).unwrap_or(false);
                            let resolved = if item.id.starts_with("unknown-")
                                || item.id.contains("exception")
                            {
                                identified
                            } else {
                                ping.is_some() || identified
                            };
                            RetestResult {
                                id: item.id.clone(),
                                resolved,
                                detail: format!(
                                    "ping {} · BACnet {} · Modbus {}",
                                    ping.map(|ms| format!("{ms:.0} ms")).unwrap_or_else(|| "no reply".into()),
                                    if bacnet.is_empty() { "no I-Am" } else { "I-Am OK" },
                                    match &modbus {
                                        Some(m) if m.exception.is_none() => "identified OK",
                                        Some(_) => "exception",
                                        None => "no reply",
                                    }
                                ),
                            }
                        }
                        Err(_) => RetestResult {
                            id: item.id.clone(),
                            resolved: false,
                            detail: format!("No IP target to retest ({})", item.retest_target),
                        },
                    }
                }
                "serial-device" | "capture" => {
                    if req.simulator {
                        let key = if item.id.starts_with("silent-") {
                            "silentSlave"
                        } else if item.id == "crc-errors" {
                            "crc"
                        } else {
                            ""
                        };
                        let resolved = key.is_empty() || !fault_active(key);
                        RetestResult {
                            id: item.id.clone(),
                            resolved,
                            detail: if resolved {
                                "Simulator virtual bus: fault cleared, device responding".into()
                            } else {
                                "Simulator virtual bus: fault still active".into()
                            },
                        }
                    } else {
                        RetestResult {
                            id: item.id.clone(),
                            resolved: false,
                            detail: "Run a fresh listen-only capture window (or active-read poll) and re-analyze — serial health updates from new evidence, never assumed.".into(),
                        }
                    }
                }
                "scan" => RetestResult {
                    id: item.id.clone(),
                    resolved: false,
                    detail: "Rescan the network; advisor/health update from the new scan evidence.".into(),
                },
                _ => RetestResult {
                    id: item.id.clone(),
                    resolved: false,
                    detail: "No automated retest for this item — verify manually.".into(),
                },
            }
        })
        .collect()
}

// ---------------------------------------------------------------- watch

#[derive(Debug, Clone, Deserialize, Default)]
pub struct WatchSnapshot {
    pub health: u32,
    pub devices: Vec<WatchDevice>,
    pub error_frames: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WatchDevice {
    pub key: String,
    pub name: String,
    pub health: u32,
    pub online: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct WatchAlert {
    pub level: String, // CRITICAL | HIGH | MEDIUM | INFO
    pub text: String,
}

/// Alert thresholds: device offline = CRITICAL, health drop ≥10 = HIGH,
/// error-frame spike ≥10 new = HIGH (≥3 MEDIUM), new device = INFO,
/// device recovered = INFO.
pub fn watch_evaluate(prev: &WatchSnapshot, next: &WatchSnapshot) -> Vec<WatchAlert> {
    let mut alerts = Vec::new();
    for d in &next.devices {
        match prev.devices.iter().find(|p| p.key == d.key) {
            None => alerts.push(WatchAlert {
                level: "INFO".into(),
                text: format!("New device appeared: {} ({})", d.name, d.key),
            }),
            Some(p) => {
                if p.online && !d.online {
                    alerts.push(WatchAlert {
                        level: "CRITICAL".into(),
                        text: format!("Device went offline: {} ({})", d.name, d.key),
                    });
                } else if !p.online && d.online {
                    alerts.push(WatchAlert {
                        level: "INFO".into(),
                        text: format!("Device recovered: {} ({})", d.name, d.key),
                    });
                }
            }
        }
    }
    for p in &prev.devices {
        if p.online && !next.devices.iter().any(|d| d.key == p.key) {
            alerts.push(WatchAlert {
                level: "CRITICAL".into(),
                text: format!("Device disappeared: {} ({})", p.name, p.key),
            });
        }
    }
    if prev.health.saturating_sub(next.health) >= 10 {
        alerts.push(WatchAlert {
            level: "HIGH".into(),
            text: format!("Health dropped {} → {}", prev.health, next.health),
        });
    }
    let spike = next.error_frames.saturating_sub(prev.error_frames);
    if spike >= 10 {
        alerts.push(WatchAlert {
            level: "HIGH".into(),
            text: format!("Error spike: +{spike} error frames since last watch cycle"),
        });
    } else if spike >= 3 {
        alerts.push(WatchAlert {
            level: "MEDIUM".into(),
            text: format!("Errors rising: +{spike} error frames since last watch cycle"),
        });
    }
    alerts
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::health::{Evidence, FrameEvidence, IpDeviceEvidence, SerialDeviceEvidence};

    fn evidence() -> Evidence {
        Evidence {
            interface_kind: "ethernet".into(),
            scan_range: "192.168.1.0/24".into(),
            duration_s: 120.0,
            ip_devices: vec![IpDeviceEvidence {
                ip: "192.168.1.77".into(),
                name: "Unknown".into(),
                flags: vec!["unknown".into()],
                health: 25,
                ..Default::default()
            }],
            serial_devices: vec![SerialDeviceEvidence {
                key: "rtu-9".into(),
                name: "Slave 9".into(),
                protocol: "Modbus RTU".into(),
                health: 0,
                frames: 14,
                errors: 14,
                silent: true,
            }],
            frames: FrameEvidence { total: 500, errors: 17, crc_errors: 3, timeouts: 14, bus_load_percent: 80.0, ..Default::default() },
            ..Default::default()
        }
    }

    #[test]
    fn advisor_priority_checks_gain() {
        let a = analyze(&evidence());
        assert_eq!(a.advisor[0].priority, "CRITICAL");
        assert!(a.advisor.iter().all(|i| i.checks.len() >= 2));
        assert_eq!(a.estimated_gain, a.health.deductions.iter().map(|d| d.points).sum::<u32>());
        let silent = a.advisor.iter().find(|i| i.id == "silent-rtu-9").unwrap();
        assert_eq!(silent.evidence_kind, "frame");
        assert!(silent.checks.iter().any(|c| c.contains("A/B")));
    }

    #[test]
    fn retest_simulator_resolved_when_fault_cleared() {
        let req = RetestRequest {
            items: vec![RetestItem { id: "silent-rtu-9".into(), retest_kind: "serial-device".into(), retest_target: "rtu-timeout-9".into() }],
            bacnet_port: 47808,
            modbus_port: 502,
            simulator: true,
            simulator_faults: vec![],
        };
        assert!(retest(&req)[0].resolved);
        let req2 = RetestRequest { simulator_faults: vec!["silentSlave".into()], ..req };
        assert!(!retest(&req2)[0].resolved);
    }

    #[test]
    fn watch_alert_thresholds() {
        let prev = WatchSnapshot {
            health: 90,
            devices: vec![WatchDevice { key: "192.168.1.21".into(), name: "AHU".into(), health: 96, online: true }],
            error_frames: 2,
        };
        let next = WatchSnapshot { health: 70, devices: vec![], error_frames: 20 };
        let alerts = watch_evaluate(&prev, &next);
        assert!(alerts.iter().any(|a| a.level == "CRITICAL"));
        assert!(alerts.iter().any(|a| a.text.contains("Health dropped")));
        assert!(alerts.iter().any(|a| a.text.contains("Error spike")));
        assert!(watch_evaluate(&prev, &prev).is_empty());
    }
}
