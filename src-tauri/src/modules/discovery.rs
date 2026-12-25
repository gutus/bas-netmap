//! IP network discovery engine: active probes only, no capture
//! driver needed. Ping sweep, ARP table, MAC OUI vendor, reverse DNS/mDNS
//! best effort, TCP probe 80/443/502, HTTP/HTTPS title, BACnet/IP Who-Is +
//! ReadProperty identity, Modbus TCP MEI identification. Duplicate-IP and
//! unknown-device flags. Bounded concurrency and timeouts; read-only.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{Ipv4Addr, TcpStream};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use super::bacnet::{self, BacnetDevice};
use super::interfaces::InterfaceKind;
use super::modbus::{self, ModbusDevice};
use super::netutil::{
    arp_map, mdns_reverse_name, parse_scan_range, ping_once, read_arp_table, vendor_for_mac,
};

#[derive(Debug, Clone, Deserialize)]
pub struct ScanRequest {
    pub interface_name: String,
    pub interface_kind: String,
    pub scan_range: String,
    pub bacnet_port: u16,
    pub broadcast: Option<String>,
    pub wifi_signal_dbm: Option<i32>,
    /// Test-only port override (automated tests use loopback responders).
    #[serde(default)]
    pub modbus_port_override: Option<u16>,
    /// Test-only: probe every host in range and skip ARP/hostname.
    #[serde(default)]
    pub loopback_probe: bool,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct DiscoveredDevice {
    pub ip: String,
    pub name: String,
    pub hostname: Option<String>,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub protocols: Vec<String>,
    pub ping_ms: Option<f64>,
    pub open_ports: Vec<u16>,
    pub web_url: Option<String>,
    pub web_title: Option<String>,
    pub bacnet: Option<BacnetDevice>,
    pub modbus: Option<ModbusDevice>,
    pub flags: Vec<String>,
    pub health: u32,
    pub link_evidence: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Deduction {
    pub label: String,
    pub points: u32,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AdvisorFinding {
    pub priority: String,
    pub text: String,
    pub gain: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanResult {
    pub interface_name: String,
    pub scan_range: String,
    pub scanned_hosts: usize,
    pub alive_hosts: usize,
    pub duration_ms: u64,
    pub devices: Vec<DiscoveredDevice>,
    pub ip_score: u32,
    pub deductions: Vec<Deduction>,
    pub advisor: Vec<AdvisorFinding>,
    pub warnings: Vec<String>,
    pub timeline: Vec<String>,
    pub avg_latency_ms: Option<f64>,
    pub confidence: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanProgress {
    pub stage: String,
    pub done: usize,
    pub total: usize,
    pub message: String,
}

const PING_TIMEOUT: Duration = Duration::from_millis(700);
const TCP_TIMEOUT: Duration = Duration::from_millis(600);
const CONCURRENCY: usize = 32;

fn bounded_map<T, R, F>(items: Vec<T>, f: F) -> Vec<R>
where
    T: Send + 'static,
    R: Send + 'static,
    F: Fn(T) -> R + Send + Sync + 'static,
{
    let f = std::sync::Arc::new(f);
    let (tx, rx) = mpsc::channel::<R>();
    let mut chunks: Vec<Vec<T>> = (0..CONCURRENCY).map(|_| Vec::new()).collect();
    for (i, item) in items.into_iter().enumerate() {
        chunks[i % CONCURRENCY].push(item);
    }
    let mut handles = Vec::new();
    for chunk in chunks {
        if chunk.is_empty() {
            continue;
        }
        let tx = tx.clone();
        let f = f.clone();
        handles.push(std::thread::spawn(move || {
            for item in chunk {
                let _ = tx.send(f(item));
            }
        }));
    }
    drop(tx);
    let results: Vec<R> = rx.into_iter().collect();
    for h in handles {
        let _ = h.join();
    }
    results
}

fn tcp_open(ip: Ipv4Addr, port: u16) -> bool {
    TcpStream::connect_timeout(&std::net::SocketAddr::from((ip, port)), TCP_TIMEOUT).is_ok()
}

/// Fetch HTTP/HTTPS page title (read-only GET /). Self-signed controller
/// certificates will fail verification; that is reported honestly as
/// "title unavailable" rather than bypassing TLS verification.
pub fn fetch_web_title(url: &str) -> Option<String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(3)))
        .max_redirects(2)
        .build()
        .into();
    let mut response = agent.get(url).call().ok()?;
    let body = response.body_mut().read_to_string().ok()?;
    extract_title(&body)
}

pub fn extract_title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let open_end = lower[start..].find('>')? + start + 1;
    let end = lower[open_end..].find("</title>")? + open_end;
    let title = html[open_end..end].trim().replace(['\n', '\r', '\t'], " ");
    let title = title.split_whitespace().collect::<Vec<_>>().join(" ");
    if title.is_empty() {
        None
    } else {
        Some(title.chars().take(120).collect())
    }
}

/// IP health score from scan evidence (heuristic comparison index).
pub fn ip_health(
    devices: &[DiscoveredDevice],
    wifi_signal_dbm: Option<i32>,
    interface_kind: &str,
) -> (u32, Vec<Deduction>, Vec<AdvisorFinding>) {
    let mut deductions: Vec<Deduction> = Vec::new();
    let mut advisor: Vec<AdvisorFinding> = Vec::new();

    let duplicates: Vec<&DiscoveredDevice> = devices
        .iter()
        .filter(|d| d.flags.iter().any(|f| f == "duplicate-ip"))
        .collect();
    if !duplicates.is_empty() {
        let points = (duplicates.len() as u32 * 10).min(30);
        deductions.push(Deduction {
            label: "Duplicate IP conflict".into(),
            points,
            evidence: duplicates
                .iter()
                .map(|d| d.ip.clone())
                .collect::<Vec<_>>()
                .join(", "),
        });
        advisor.push(AdvisorFinding {
            priority: "CRITICAL".into(),
            text: format!(
                "Duplicate IP on {} — two devices share one address. Disconnect one, re-address, then rescan.",
                duplicates.iter().map(|d| d.ip.as_str()).collect::<Vec<_>>().join(", ")
            ),
            gain: points,
        });
    }

    let unknown: Vec<&DiscoveredDevice> = devices
        .iter()
        .filter(|d| d.flags.iter().any(|f| f == "unknown"))
        .collect();
    if !unknown.is_empty() {
        let points = (unknown.len() as u32 * 2).min(12);
        deductions.push(Deduction {
            label: "Unknown device(s)".into(),
            points,
            evidence: unknown.iter().map(|d| d.ip.clone()).collect::<Vec<_>>().join(", "),
        });
        advisor.push(AdvisorFinding {
            priority: "HIGH".into(),
            text: format!(
                "Identify unknown device(s) {} — switch-port trace, check IP conflict, disconnect test in a safe window.",
                unknown.iter().map(|d| d.ip.as_str()).collect::<Vec<_>>().join(", ")
            ),
            gain: points,
        });
    }

    let exceptions: Vec<&DiscoveredDevice> = devices
        .iter()
        .filter(|d| d.modbus.as_ref().map(|m| m.exception.is_some()).unwrap_or(false))
        .collect();
    if !exceptions.is_empty() {
        let points = (exceptions.len() as u32 * 4).min(16);
        deductions.push(Deduction {
            label: "Modbus exception response".into(),
            points,
            evidence: exceptions
                .iter()
                .map(|d| {
                    format!(
                        "{}: {}",
                        d.ip,
                        d.modbus.as_ref().and_then(|m| m.exception.clone()).unwrap_or_default()
                    )
                })
                .collect::<Vec<_>>()
                .join("; "),
        });
        advisor.push(AdvisorFinding {
            priority: "HIGH".into(),
            text: "Modbus exception — verify register map/offset/unit id against the device manual, then retest.".into(),
            gain: points,
        });
    }

    let latencies: Vec<f64> = devices.iter().filter_map(|d| d.ping_ms).collect();
    if !latencies.is_empty() {
        let avg = latencies.iter().sum::<f64>() / latencies.len() as f64;
        let max = latencies.iter().cloned().fold(0.0, f64::max);
        if avg > 100.0 {
            deductions.push(Deduction {
                label: "High average latency".into(),
                points: 8,
                evidence: format!("avg {avg:.0} ms, max {max:.0} ms"),
            });
            advisor.push(AdvisorFinding {
                priority: "MEDIUM".into(),
                text: "High latency — check switch port errors, cable quality, duplex mismatch and Wi-Fi signal, then re-measure.".into(),
                gain: 8,
            });
        } else if avg > 40.0 || max > 200.0 {
            deductions.push(Deduction {
                label: "Elevated latency / jitter".into(),
                points: 4,
                evidence: format!("avg {avg:.0} ms, max {max:.0} ms"),
            });
            advisor.push(AdvisorFinding {
                priority: "LOW".into(),
                text: "Watch latency jitter — re-measure after fixing higher-priority items.".into(),
                gain: 4,
            });
        }
    }

    let no_ping_but_alive: Vec<&DiscoveredDevice> = devices
        .iter()
        .filter(|d| d.ping_ms.is_none() && (!d.open_ports.is_empty() || d.bacnet.is_some()))
        .collect();
    if !no_ping_but_alive.is_empty() {
        deductions.push(Deduction {
            label: "ICMP blocked (device alive via BACnet/TCP)".into(),
            points: 1,
            evidence: no_ping_but_alive.iter().map(|d| d.ip.clone()).collect::<Vec<_>>().join(", "),
        });
        advisor.push(AdvisorFinding {
            priority: "LOW".into(),
            text: "Ping blocked but device answers BACnet/TCP — firewall note, not offline. Allow ICMP for easier troubleshooting if policy permits.".into(),
            gain: 1,
        });
    }

    if interface_kind == "wifi" {
        if let Some(dbm) = wifi_signal_dbm {
            if dbm < -75 {
                deductions.push(Deduction {
                    label: "Weak Wi-Fi signal".into(),
                    points: 8,
                    evidence: format!("{dbm} dBm"),
                });
                advisor.push(AdvisorFinding {
                    priority: "HIGH".into(),
                    text: "Weak Wi-Fi signal — move closer to the AP or use wired Ethernet for a complete, reliable scan.".into(),
                    gain: 8,
                });
            } else if dbm < -65 {
                deductions.push(Deduction {
                    label: "Fair Wi-Fi signal".into(),
                    points: 3,
                    evidence: format!("{dbm} dBm"),
                });
            }
        }
    }

    if devices.is_empty() {
        deductions.push(Deduction {
            label: "No devices found".into(),
            points: 40,
            evidence: "Scan range answered nothing".into(),
        });
        advisor.push(AdvisorFinding {
            priority: "CRITICAL".into(),
            text: "No devices found — check cable/link, laptop IP/subnet, Public/Private profile, Wi-Fi client isolation, and scan range.".into(),
            gain: 40,
        });
    }

    let total: u32 = deductions.iter().map(|d| d.points).sum();
    (100u32.saturating_sub(total), deductions, advisor)
}

fn device_health(device: &DiscoveredDevice) -> u32 {
    let mut score: i32 = 100;
    if device.flags.iter().any(|f| f == "duplicate-ip") {
        score -= 60;
    }
    if device.flags.iter().any(|f| f == "unknown") {
        score -= 30;
    }
    if device.modbus.as_ref().map(|m| m.exception.is_some()).unwrap_or(false) {
        score -= 25;
    }
    if let Some(ms) = device.ping_ms {
        if ms > 200.0 {
            score -= 20;
        } else if ms > 80.0 {
            score -= 10;
        }
    } else if device.bacnet.is_none() && device.open_ports.is_empty() {
        score -= 30;
    }
    score.clamp(0, 100) as u32
}

pub fn run_scan<F>(request: &ScanRequest, mut progress: F) -> Result<ScanResult, String>
where
    F: FnMut(ScanProgress),
{
    let started = Instant::now();
    let hosts = parse_scan_range(&request.scan_range)?;
    let total = hosts.len();
    let mut timeline = vec![format!(
        "Scan started on interface '{}' ({}) range {} — {} hosts, active probes only, read-only{}",
        request.interface_name,
        request.interface_kind,
        request.scan_range,
        total,
        if request.loopback_probe { "" } else { "" }
    )];
    let mut warnings = Vec::new();
    match request.interface_kind.as_str() {
        "wifi" => warnings.push(
            "Wi-Fi scan: client isolation can hide devices; BACnet broadcast may not cross the AP — unicast Who-Is also sent to alive hosts.".into(),
        ),
        "vpn" => warnings.push(
            "VPN scan: routed only — no ARP/broadcast discovery across the tunnel; unicast probes only.".into(),
        ),
        "tether-cellular" => warnings.push(
            "Tethering/cellular scan: NAT limits visibility to the tethered subnet.".into(),
        ),
        _ => {}
    }

    // 1) Ping sweep (bounded).
    progress(ScanProgress {
        stage: "ping".into(),
        done: 0,
        total,
        message: format!("Ping sweep {total} hosts…"),
    });
    let ping_results = bounded_map(hosts.clone(), |ip| (ip, ping_once(ip, PING_TIMEOUT)));
    let mut ping_map: HashMap<Ipv4Addr, Option<f64>> = HashMap::new();
    for (ip, ms) in ping_results {
        ping_map.insert(ip, ms);
    }
    let mut alive: Vec<Ipv4Addr> = ping_map
        .iter()
        .filter(|(_, ms)| ms.is_some())
        .map(|(ip, _)| *ip)
        .collect();

    // 2) ARP table (also catches ICMP-blocked devices + duplicate IPs).
    progress(ScanProgress {
        stage: "arp".into(),
        done: total,
        total,
        message: "Reading ARP table…".into(),
    });
    let arp_entries = if request.loopback_probe { Vec::new() } else { read_arp_table() };
    let arp = arp_map(&arp_entries);
    let host_set: std::collections::HashSet<Ipv4Addr> = hosts.iter().cloned().collect();
    for ip in arp.keys() {
        if host_set.contains(ip) && !alive.contains(ip) {
            alive.push(*ip);
        }
    }
    alive.sort();
    timeline.push(format!(
        "Ping sweep + ARP: {} alive of {} scanned",
        alive.len(),
        total
    ));
    // ICMP may be blocked (or ping unavailable): if nothing answered ping,
    // still probe TCP/BACnet on the range (bounded to /24-sized ranges) so
    // ICMP-blocked controllers are found. Loopback test probes.
    let probe_targets: Vec<Ipv4Addr> = if request.loopback_probe || (alive.is_empty() && total <= 254) {
        if alive.is_empty() && !request.loopback_probe {
            warnings.push(
                "No host answered ping — ICMP may be blocked; probing TCP/BACnet directly on the scan range.".into(),
            );
        }
        hosts.clone()
    } else {
        alive.clone()
    };

    // 3) TCP probes 80/443/502  on alive hosts.
    progress(ScanProgress {
        stage: "tcp".into(),
        done: 0,
        total: alive.len(),
        message: "Probing TCP 80/443/502…".into(),
    });
    let modbus_port = request.modbus_port_override.unwrap_or(502);
    let tcp_results = bounded_map(probe_targets.clone(), move |ip| {
        let mut open = Vec::new();
        for port in [80u16, 443, modbus_port] {
            if tcp_open(ip, port) {
                open.push(port);
            }
        }
        (ip, open)
    });
    let mut ports_map: HashMap<Ipv4Addr, Vec<u16>> = HashMap::new();
    for (ip, ports) in tcp_results {
        ports_map.insert(ip, ports);
    }

    // 4) BACnet Who-Is: broadcast (unless VPN/loopback) + unicast to alive.
    progress(ScanProgress {
        stage: "bacnet".into(),
        done: 0,
        total: alive.len(),
        message: "BACnet/IP Who-Is…".into(),
    });
    let broadcast = if request.interface_kind == "vpn" || request.loopback_probe {
        None
    } else {
        request.broadcast.as_deref().and_then(|b| b.parse::<Ipv4Addr>().ok())
    };
    let mut bacnet_devices = bacnet::who_is_collect(
        broadcast,
        &probe_targets,
        request.bacnet_port,
        Duration::from_millis(1600),
    );
    // Enrich identity read-only (bounded by device count, short timeouts).
    for device in bacnet_devices.iter_mut() {
        bacnet::enrich_device(device, request.bacnet_port, Duration::from_millis(700));
    }
    if !bacnet_devices.is_empty() {
        timeline.push(format!(
            "BACnet Who-Is: {} device(s) answered I-Am",
            bacnet_devices.len()
        ));
    }
    let mut bacnet_map: HashMap<String, BacnetDevice> = HashMap::new();
    for d in bacnet_devices {
        bacnet_map.insert(d.ip.clone(), d);
    }

    // 5) Modbus identification where the Modbus port is open.
    progress(ScanProgress {
        stage: "modbus".into(),
        done: 0,
        total: alive.len(),
        message: "Modbus TCP identification (read-only)…".into(),
    });
    let modbus_targets: Vec<Ipv4Addr> = probe_targets
        .iter()
        .cloned()
        .filter(|ip| {
            ports_map
                .get(ip)
                .map(|p| p.contains(&modbus_port))
                .unwrap_or(false)
        })
        .collect();
    let modbus_results = bounded_map(modbus_targets, move |ip| {
        (ip, modbus::identify(ip, modbus_port, Duration::from_millis(900)))
    });
    let mut modbus_map: HashMap<String, ModbusDevice> = HashMap::new();
    for (ip, device) in modbus_results {
        if let Some(device) = device {
            modbus_map.insert(ip.to_string(), device);
        }
    }

    // 6) Assemble devices: alive hosts + BACnet-only responders.
    let mut device_ips: Vec<Ipv4Addr> = alive.clone();
    // Hosts found only via TCP probe (ICMP blocked) are devices too.
    for (ip, ports) in &ports_map {
        if !ports.is_empty() && !device_ips.contains(ip) {
            device_ips.push(*ip);
        }
    }
    if request.loopback_probe {
        for ip in &hosts {
            if !device_ips.contains(ip) {
                device_ips.push(*ip);
            }
        }
    }
    for ip_str in bacnet_map.keys() {
        if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
            if !device_ips.contains(&ip) {
                device_ips.push(ip);
            }
        }
    }
    device_ips.sort();

    progress(ScanProgress {
        stage: "identify".into(),
        done: 0,
        total: device_ips.len(),
        message: "Identifying devices (vendor, hostname, web title)…".into(),
    });

    let mut devices: Vec<DiscoveredDevice> = Vec::new();
    for ip in &device_ips {
        let ip_str = ip.to_string();
        let macs = arp.get(ip).cloned().unwrap_or_default();
        let mac = macs.first().cloned();
        let vendor = mac
            .as_deref()
            .and_then(vendor_for_mac)
            .map(|v| v.to_string());
        let open_ports = ports_map.get(ip).cloned().unwrap_or_default();
        let bacnet_dev = bacnet_map.get(&ip_str).cloned();
        let modbus_dev = modbus_map.get(&ip_str).cloned();

        let mut protocols = vec!["ip".to_string()];
        if bacnet_dev.is_some() {
            protocols.push("bacnet".into());
        }
        if modbus_dev.is_some() {
            protocols.push("modbus".into());
        }

        let web_url = if open_ports.contains(&443) {
            Some(format!("https://{ip}/"))
        } else if open_ports.contains(&80) {
            Some(format!("http://{ip}/"))
        } else {
            None
        };
        let web_title = web_url.as_deref().and_then(fetch_web_title);

        let hostname = if request.loopback_probe {
            None
        } else {
            mdns_reverse_name(*ip, Duration::from_millis(250))
        };

        let mut flags = Vec::new();
        if macs.len() > 1 {
            flags.push("duplicate-ip".into());
        }
        let producer_known = vendor.as_deref().map(|v| v != "Locally administered / randomized MAC" && v != "Private").unwrap_or(false);
        let identified = bacnet_dev.is_some()
            || modbus_dev.is_some()
            || web_title.is_some()
            || hostname.is_some()
            || producer_known;
        if !identified {
            flags.push("unknown".into());
        }
        if ping_map.get(ip).cloned().flatten().is_none()
            && (bacnet_dev.is_some() || !open_ports.is_empty())
        {
            flags.push("icmp-blocked".into());
        }

        let name = bacnet_dev
            .as_ref()
            .and_then(|b| b.object_name.clone())
            .or_else(|| {
                modbus_dev.as_ref().and_then(|m| {
                    m.product_name.clone().or_else(|| m.vendor_name.clone())
                })
            })
            .or_else(|| web_title.clone())
            .or_else(|| hostname.clone())
            .or_else(|| vendor.clone().map(|v| format!("{v} device")))
            .unwrap_or_else(|| format!("Unknown {ip}"));

        let mut device = DiscoveredDevice {
            ip: ip_str,
            name,
            hostname,
            mac,
            vendor,
            protocols,
            ping_ms: ping_map.get(ip).cloned().flatten(),
            open_ports,
            web_url,
            web_title,
            bacnet: bacnet_dev,
            modbus: modbus_dev,
            flags,
            health: 0,
            link_evidence: if request.loopback_probe {
                "loopback".into()
            } else {
                "inferred (no SNMP/LLDP confirmation yet)".into()
            },
        };
        device.health = device_health(&device);
        devices.push(device);
    }

    // Duplicate BACnet instance on different IPs is also a conflict signal.
    let mut instance_ips: HashMap<u32, Vec<String>> = HashMap::new();
    for d in &devices {
        if let Some(b) = &d.bacnet {
            instance_ips.entry(b.instance).or_default().push(d.ip.clone());
        }
    }
    for (instance, ips) in instance_ips.iter().filter(|(_, ips)| ips.len() > 1) {
        warnings.push(format!(
            "BACnet device instance {instance} answered from multiple IPs: {} — check for duplicate instance/IP conflict.",
            ips.join(", ")
        ));
    }

    let (ip_score, deductions, advisor) =
        ip_health(&devices, request.wifi_signal_dbm, &request.interface_kind);
    let latencies: Vec<f64> = devices.iter().filter_map(|d| d.ping_ms).collect();
    let avg_latency_ms = if latencies.is_empty() {
        None
    } else {
        Some(latencies.iter().sum::<f64>() / latencies.len() as f64)
    };
    let confidence = if devices.len() >= 5 {
        "High"
    } else if !devices.is_empty() {
        "Medium"
    } else {
        "Low"
    }
    .to_string();

    timeline.push(format!(
        "Scan complete: {} device(s), IP health {} (heuristic index)",
        devices.len(),
        ip_score
    ));
    progress(ScanProgress {
        stage: "done".into(),
        done: total,
        total,
        message: format!("Scan complete — {} device(s)", devices.len()),
    });

    Ok(ScanResult {
        interface_name: request.interface_name.clone(),
        scan_range: request.scan_range.clone(),
        scanned_hosts: total,
        alive_hosts: alive.len(),
        duration_ms: started.elapsed().as_millis() as u64,
        devices,
        ip_score,
        deductions,
        advisor,
        warnings,
        timeline,
        avg_latency_ms,
        confidence,
    })
}

pub fn kind_str(kind: &InterfaceKind) -> &'static str {
    match kind {
        InterfaceKind::Ethernet => "ethernet",
        InterfaceKind::Wifi => "wifi",
        InterfaceKind::TetherCellular => "tether-cellular",
        InterfaceKind::Vpn => "vpn",
        InterfaceKind::Virtual => "virtual",
        InterfaceKind::Loopback => "loopback",
        InterfaceKind::Unknown => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::simulator::Simulator;

    #[test]
    fn title_extract() {
        assert_eq!(
            extract_title("<html><head><title> AHU Controller </title></head>"),
            Some("AHU Controller".into())
        );
        assert_eq!(extract_title("<html>no title</html>"), None);
    }

    #[test]
    fn health_deductions() {
        let mut unknown = DiscoveredDevice {
            ip: "192.168.1.77".into(),
            flags: vec!["unknown".into()],
            ping_ms: Some(5.0),
            ..Default::default()
        };
        unknown.health = device_health(&unknown);
        assert!(unknown.health < 75);
        let (score, deductions, advisor) = ip_health(&[unknown], None, "ethernet");
        assert_eq!(score, 98);
        assert_eq!(deductions.len(), 1);
        assert_eq!(advisor[0].priority, "HIGH");
    }

    #[test]
    fn loopback_discovery_finds_test_devices() {
        let sim = Simulator::start().expect("simulator starts");
        let request = ScanRequest {
            interface_name: "lo".into(),
            interface_kind: "loopback".into(),
            scan_range: "127.0.0.1/32".into(),
            bacnet_port: sim.bacnet_port,
            broadcast: None,
            wifi_signal_dbm: None,
            modbus_port_override: Some(sim.modbus_port),
            loopback_probe: true,
        };
        let result = run_scan(&request, |_| {}).expect("scan runs");
        assert_eq!(result.devices.len(), 1, "devices: {:?}", result.devices);
        let device = &result.devices[0];
        let bacnet = device.bacnet.as_ref().expect("BACnet virtual device found");
        assert_eq!(bacnet.instance, 2101);
        assert_eq!(
            bacnet.object_name.as_deref(),
            Some("AHU-01 Controller (SIMULATOR)")
        );
        let modbus = device.modbus.as_ref().expect("Modbus virtual device found");
        assert_eq!(modbus.vendor_name.as_deref(), Some("Simulator Controls"));
        assert_eq!(modbus.registers, vec![2304, 126, 500, 0]);
        assert!(!result.devices.is_empty());
        sim.stop();
    }
}
