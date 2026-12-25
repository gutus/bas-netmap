//! Safe Apply + Auto-Restore platform layer (Slice 2).
//!
//! Snapshot → IP-conflict guard → apply → post-apply test → auto-restore.
//! Command construction is pure and unit-tested per OS (Windows
//! netsh/PowerShell incl. Public/Private, macOS networksetup, Linux nmcli).
//! Execution only happens on explicit UI confirmation; dry-run is default.
//! Nothing here runs during tests against a real interface.

use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::process::Command;
use std::time::Duration;

use super::netutil::{arp_map, ping_once, read_arp_table};

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OsKind {
    Windows,
    Macos,
    Linux,
}

pub fn current_os() -> OsKind {
    if cfg!(target_os = "windows") {
        OsKind::Windows
    } else if cfg!(target_os = "macos") {
        OsKind::Macos
    } else {
        OsKind::Linux
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionSettings {
    pub interface_name: String,
    /// "dhcp" or "static"
    pub mode: String,
    pub ip: Option<String>,
    pub netmask: Option<String>,
    pub gateway: Option<String>,
    pub dns: Option<String>,
    /// Windows only: "Private" / "Public"
    pub profile: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CommandStep {
    pub label: String,
    pub program: String,
    pub args: Vec<String>,
    pub display: String,
}

fn step(label: &str, program: &str, args: &[&str]) -> CommandStep {
    let display = format!(
        "{} {}",
        program,
        args.iter()
            .map(|a| if a.contains(' ') { format!("\"{a}\"") } else { a.to_string() })
            .collect::<Vec<_>>()
            .join(" ")
    );
    CommandStep {
        label: label.to_string(),
        program: program.to_string(),
        args: args.iter().map(|s| s.to_string()).collect(),
        display,
    }
}

fn prefix_from_netmask(netmask: &str) -> Option<u32> {
    let mask: Ipv4Addr = netmask.parse().ok()?;
    Some(u32::from(mask).count_ones())
}

/// Build apply commands for the target settings. Pure — no execution.
pub fn build_apply_commands(os: OsKind, s: &ConnectionSettings) -> Result<Vec<CommandStep>, String> {
    let iface = s.interface_name.trim();
    if iface.is_empty() {
        return Err("Interface name is required".into());
    }
    let dhcp = s.mode.eq_ignore_ascii_case("dhcp");
    let mut steps = Vec::new();
    match os {
        OsKind::Windows => {
            if dhcp {
                steps.push(step(
                    "Set DHCP address",
                    "netsh",
                    &["interface", "ip", "set", "address", &format!("name={iface}"), "dhcp"],
                ));
                steps.push(step(
                    "Set DHCP DNS",
                    "netsh",
                    &["interface", "ip", "set", "dns", &format!("name={iface}"), "dhcp"],
                ));
            } else {
                let ip = s.ip.as_deref().ok_or("Static mode needs a laptop IP")?;
                let mask = s.netmask.as_deref().unwrap_or("255.255.255.0");
                let mut args = vec![
                    "interface".into(),
                    "ip".into(),
                    "set".into(),
                    "address".into(),
                    format!("name={iface}"),
                    "static".into(),
                    ip.to_string(),
                    mask.to_string(),
                ];
                if let Some(gw) = &s.gateway {
                    if !gw.is_empty() {
                        args.push(gw.clone());
                    }
                }
                steps.push(step(
                    "Set static IP",
                    "netsh",
                    &args.iter().map(|a| a.as_str()).collect::<Vec<_>>(),
                ));
                if let Some(dns) = &s.dns {
                    if !dns.is_empty() {
                        steps.push(step(
                            "Set DNS",
                            "netsh",
                            &["interface", "ip", "set", "dns", &format!("name={iface}"), "static", dns],
                        ));
                    }
                }
            }
            if let Some(profile) = &s.profile {
                let category = if profile.eq_ignore_ascii_case("private") {
                    "Private"
                } else {
                    "Public"
                };
                steps.push(step(
                    "Set network profile",
                    "powershell",
                    &[
                        "-NoProfile",
                        "-Command",
                        &format!(
                            "Set-NetConnectionProfile -InterfaceAlias '{iface}' -NetworkCategory {category}"
                        ),
                    ],
                ));
            }
        }
        OsKind::Macos => {
            // macOS networksetup works on the network *service* name; the UI
            // passes the service name (often "Wi-Fi" / "Ethernet").
            if dhcp {
                steps.push(step("Set DHCP", "networksetup", &["-setdhcp", iface]));
                steps.push(step(
                    "Clear manual DNS",
                    "networksetup",
                    &["-setdnsservers", iface, "Empty"],
                ));
            } else {
                let ip = s.ip.as_deref().ok_or("Static mode needs a laptop IP")?;
                let mask = s.netmask.as_deref().unwrap_or("255.255.255.0");
                let gw = s.gateway.as_deref().unwrap_or("");
                steps.push(step(
                    "Set manual IP",
                    "networksetup",
                    &["-setmanual", iface, ip, mask, gw],
                ));
                if let Some(dns) = &s.dns {
                    if !dns.is_empty() {
                        steps.push(step(
                            "Set DNS",
                            "networksetup",
                            &["-setdnsservers", iface, dns],
                        ));
                    }
                }
            }
        }
        OsKind::Linux => {
            // nmcli connection name = interface name by default on most distros.
            if dhcp {
                steps.push(step(
                    "Set DHCP (auto)",
                    "nmcli",
                    &["connection", "modify", iface, "ipv4.method", "auto"],
                ));
            } else {
                let ip = s.ip.as_deref().ok_or("Static mode needs a laptop IP")?;
                let prefix = s
                    .netmask
                    .as_deref()
                    .and_then(prefix_from_netmask)
                    .unwrap_or(24);
                let address = format!("{ip}/{prefix}");
                let mut args = vec![
                    "connection".to_string(),
                    "modify".to_string(),
                    iface.to_string(),
                    "ipv4.method".to_string(),
                    "manual".to_string(),
                    "ipv4.addresses".to_string(),
                    address,
                ];
                if let Some(gw) = &s.gateway {
                    if !gw.is_empty() {
                        args.push("ipv4.gateway".into());
                        args.push(gw.clone());
                    }
                }
                if let Some(dns) = &s.dns {
                    if !dns.is_empty() {
                        args.push("ipv4.dns".into());
                        args.push(dns.clone());
                    }
                }
                steps.push(step(
                    "Set static IP",
                    "nmcli",
                    &args.iter().map(|a| a.as_str()).collect::<Vec<_>>(),
                ));
            }
            steps.push(step(
                "Reapply connection",
                "nmcli",
                &["connection", "up", iface],
            ));
        }
    }
    Ok(steps)
}

/// Restore commands are just apply commands for the snapshot settings.
pub fn build_restore_commands(os: OsKind, snapshot: &ConnectionSettings) -> Result<Vec<CommandStep>, String> {
    build_apply_commands(os, snapshot)
}

#[derive(Debug, Clone, Serialize)]
pub struct SafeApplyPlan {
    pub os: String,
    pub dry_run: bool,
    pub admin_required: bool,
    pub admin_message: String,
    pub conflict_checked_ip: Option<String>,
    pub conflict_found: bool,
    pub conflict_detail: String,
    pub apply_steps: Vec<CommandStep>,
    pub restore_steps: Vec<CommandStep>,
    pub post_apply_tests: Vec<String>,
    pub timeline: Vec<String>,
}

/// Is the process already elevated? Best effort per OS.
pub fn is_elevated() -> bool {
    if cfg!(target_os = "windows") {
        // `net session` succeeds only for administrators.
        Command::new("net")
            .arg("session")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    } else {
        Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u32>().ok())
            .map(|uid| uid == 0)
            .unwrap_or(false)
    }
}

pub fn admin_message(os: OsKind, elevated: bool) -> String {
    if elevated {
        return "Running with administrator/root rights — apply can proceed.".into();
    }
    match os {
        OsKind::Windows => "Changing IP address or Public/Private profile needs Windows administrator permission. Restart BAS NetMap as administrator, then apply. NetMap asks once per session.".into(),
        OsKind::Macos => "Changing network settings needs macOS administrator permission — you may be prompted for your password when applying.".into(),
        OsKind::Linux => "Changing network settings needs root or polkit permission (nmcli may prompt). Run with sudo or grant polkit access, then apply.".into(),
    }
}

/// IP-conflict guard: the chosen IP must not answer ping and must not be in
/// the ARP table with a MAC. Loopback/simulator IPs skip the guard.
pub fn check_ip_conflict(ip: Ipv4Addr) -> (bool, String) {
    if ip.is_loopback() {
        return (false, format!("{ip} is loopback — conflict guard skipped (simulator)"));
    }
    let arp = arp_map(&read_arp_table());
    if let Some(macs) = arp.get(&ip) {
        if !macs.is_empty() {
            return (
                true,
                format!("{ip} already in ARP table with MAC {} — IP conflict risk", macs.join(", ")),
            );
        }
    }
    if ping_once(ip, Duration::from_millis(700)).is_some() {
        return (true, format!("{ip} answered ping — IP is already in use"));
    }
    (false, format!("{ip} did not answer ping and is not in the ARP table — appears free"))
}

/// Build a full Safe Apply plan (dry-run). Runs only the read-only conflict
/// guard; never changes interface settings.
pub fn plan_safe_apply(
    os: OsKind,
    target: &ConnectionSettings,
    snapshot: &ConnectionSettings,
    run_conflict_guard: bool,
) -> Result<SafeApplyPlan, String> {
    let apply_steps = build_apply_commands(os, target)?;
    let restore_steps = build_restore_commands(os, snapshot)?;
    let (conflict_found, conflict_detail, conflict_checked_ip) =
        if run_conflict_guard && !target.mode.eq_ignore_ascii_case("dhcp") {
            if let Some(ip_str) = &target.ip {
                if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
                    let (found, detail) = check_ip_conflict(ip);
                    (found, detail, Some(ip_str.clone()))
                } else {
                    (false, format!("Chosen IP {ip_str} is not a valid IPv4 address"), Some(ip_str.clone()))
                }
            } else {
                (false, "No static IP chosen — conflict guard not needed".into(), None)
            }
        } else {
            (false, "Conflict guard skipped (DHCP or disabled)".into(), None)
        };
    let elevated = is_elevated();
    Ok(SafeApplyPlan {
        os: format!("{os:?}"),
        dry_run: true,
        admin_required: !elevated,
        admin_message: admin_message(os, elevated),
        conflict_checked_ip,
        conflict_found,
        conflict_detail: conflict_detail.clone(),
        apply_steps,
        restore_steps,
        post_apply_tests: vec![
            "Link up on selected interface".into(),
            "Gateway ping".into(),
            "BACnet Who-Is broadcast".into(),
            "Modbus TCP poll (read-only)".into(),
        ],
        timeline: vec![
            format!(
                "Safe Apply plan built for interface '{}' ({}) — dry-run, nothing changed",
                target.interface_name, target.mode
            ),
            format!("IP-conflict guard: {conflict_detail}"),
            "Snapshot of previous settings retained for auto-restore".into(),
        ],
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct StepResult {
    pub label: String,
    pub display: String,
    pub success: bool,
    pub output: String,
}

/// Execute steps. Only called after explicit UI confirmation. Stops at the
/// first failure so restore can run.
pub fn execute_steps(steps: &[CommandStep]) -> Vec<StepResult> {
    let mut results = Vec::new();
    for s in steps {
        match Command::new(&s.program).args(&s.args).output() {
            Ok(out) => {
                let text = format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                )
                .trim()
                .to_string();
                let success = out.status.success();
                results.push(StepResult {
                    label: s.label.clone(),
                    display: s.display.clone(),
                    success,
                    output: text,
                });
                if !success {
                    break;
                }
            }
            Err(e) => {
                results.push(StepResult {
                    label: s.label.clone(),
                    display: s.display.clone(),
                    success: false,
                    output: e.to_string(),
                });
                break;
            }
        }
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    fn static_settings() -> ConnectionSettings {
        ConnectionSettings {
            interface_name: "Ethernet 2".into(),
            mode: "static".into(),
            ip: Some("192.168.1.10".into()),
            netmask: Some("255.255.255.0".into()),
            gateway: Some("192.168.1.1".into()),
            dns: Some("192.168.1.1".into()),
            profile: Some("Private".into()),
        }
    }

    #[test]
    fn windows_static_and_profile() {
        let steps = build_apply_commands(OsKind::Windows, &static_settings()).unwrap();
        assert!(steps[0].display.contains("netsh interface ip set address"));
        assert!(steps[0].display.contains("192.168.1.10"));
        assert!(steps.iter().any(|s| s.display.contains("Set-NetConnectionProfile")));
        assert!(steps.iter().any(|s| s.display.contains("Private")));
    }

    #[test]
    fn windows_dhcp() {
        let mut s = static_settings();
        s.mode = "dhcp".into();
        let steps = build_apply_commands(OsKind::Windows, &s).unwrap();
        assert!(steps[0].display.ends_with("dhcp"));
    }

    #[test]
    fn macos_manual() {
        let mut s = static_settings();
        s.interface_name = "Wi-Fi".into();
        let steps = build_apply_commands(OsKind::Macos, &s).unwrap();
        assert_eq!(
            steps[0].display,
            "networksetup -setmanual Wi-Fi 192.168.1.10 255.255.255.0 192.168.1.1"
        );
    }

    #[test]
    fn linux_nmcli() {
        let mut s = static_settings();
        s.interface_name = "wlan0".into();
        let steps = build_apply_commands(OsKind::Linux, &s).unwrap();
        assert!(steps[0].display.contains("ipv4.addresses 192.168.1.10/24"));
        assert!(steps[0].display.contains("ipv4.gateway 192.168.1.1"));
        assert!(steps.last().unwrap().display.contains("connection up wlan0"));
    }

    #[test]
    fn restore_is_apply_of_snapshot() {
        let snapshot = ConnectionSettings {
            interface_name: "Ethernet 2".into(),
            mode: "dhcp".into(),
            ip: None,
            netmask: None,
            gateway: None,
            dns: None,
            profile: Some("Public".into()),
        };
        let steps = build_restore_commands(OsKind::Windows, &snapshot).unwrap();
        assert!(steps[0].display.contains("dhcp"));
        assert!(steps.iter().any(|s| s.display.contains("Public")));
    }

    #[test]
    fn plan_dry_run_no_conflict_for_loopback() {
        let mut target = static_settings();
        target.ip = Some("127.0.0.1".into());
        let plan = plan_safe_apply(OsKind::Linux, &target, &static_settings(), true).unwrap();
        assert!(plan.dry_run);
        assert!(!plan.conflict_found);
        assert_eq!(plan.post_apply_tests.len(), 4);
    }
}
