//! BAS NetMap Rust backend: professional read-only troubleshooter.
//! Test responders compile only under cfg(test); no simulator or
//! sample data is reachable from the shipped application.

pub mod modules;

use modules::discovery::{run_scan, ScanRequest, ScanResult};
use modules::interfaces::{list_interfaces, NetInterface};
use modules::netutil::ping_once;
use modules::safe_apply::{
    current_os, execute_steps, plan_safe_apply, ConnectionSettings, SafeApplyPlan, StepResult,
};
use modules::serial::{
    build_pcapng, list_serial_ports, start_capture, CaptureConfig, CaptureHandle, CaptureStats,
    SerialPortInfo,
};
use serde::Serialize;
use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::time::Duration;
use tauri::{AppHandle, Emitter, State};

#[derive(Serialize)]
pub struct AppInfo {
    pub name: String,
    pub version: String,
}

#[tauri::command]
fn app_info() -> AppInfo {
    AppInfo {
        name: "BAS NetMap".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
    }
}

pub struct AppState {
    snapshot: Mutex<Option<ConnectionSettings>>,
    capture: Mutex<Option<CaptureHandle>>,
}

#[tauri::command]
fn list_network_interfaces() -> Vec<NetInterface> {
    list_interfaces()
}

#[tauri::command]
async fn scan_network(app: AppHandle, request: ScanRequest) -> Result<ScanResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        run_scan(&request, |progress| {
            let _ = app.emit("scan-progress", progress);
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[derive(Serialize)]
pub struct PingResult {
    pub ip: String,
    pub ms: Option<f64>,
}

#[tauri::command]
async fn ping_device(ip: String) -> Result<PingResult, String> {
    let addr: Ipv4Addr = ip.parse().map_err(|_| format!("Invalid IP address: {ip}"))?;
    let ms = tauri::async_runtime::spawn_blocking(move || {
        ping_once(addr, Duration::from_millis(1000))
    })
    .await
    .map_err(|e| e.to_string())?;
    Ok(PingResult { ip, ms })
}

/// Open a detected controller web UI in the default browser. http/https only;
/// NetMap never handles or saves credentials (login stays in the browser).
#[tauri::command]
fn open_web_ui(url: String) -> Result<String, String> {
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err("Only http/https URLs can be opened".into());
    }
    let result = if cfg!(target_os = "windows") {
        std::process::Command::new("cmd")
            .args(["/C", "start", "", &url])
            .spawn()
    } else if cfg!(target_os = "macos") {
        std::process::Command::new("open").arg(&url).spawn()
    } else {
        std::process::Command::new("xdg-open").arg(&url).spawn()
    };
    result.map_err(|e| format!("Could not open browser: {e}"))?;
    Ok(format!("Opened {url} in the default browser"))
}

/// Dry-run Safe Apply plan. Stores the snapshot for later restore; changes
/// nothing on the interface.
#[tauri::command]
fn safe_apply_plan(
    state: State<AppState>,
    target: ConnectionSettings,
    snapshot: ConnectionSettings,
) -> Result<SafeApplyPlan, String> {
    let plan = plan_safe_apply(current_os(), &target, &snapshot, true)?;
    let mut guard = state.snapshot.lock().map_err(|e| e.to_string())?;
    *guard = Some(snapshot);
    Ok(plan)
}

/// Execute Safe Apply after explicit UI confirmation. Refuses when the
/// conflict guard found the chosen IP in use.
#[tauri::command]
fn safe_apply_execute(
    state: State<AppState>,
    target: ConnectionSettings,
    snapshot: ConnectionSettings,
) -> Result<Vec<StepResult>, String> {
    let plan = plan_safe_apply(current_os(), &target, &snapshot, true)?;
    if plan.conflict_found {
        return Err(format!(
            "IP-conflict guard blocked apply: {}",
            plan.conflict_detail
        ));
    }
    {
        let mut guard = state.snapshot.lock().map_err(|e| e.to_string())?;
        *guard = Some(snapshot);
    }
    Ok(execute_steps(&plan.apply_steps))
}

/// Restore the snapshot stored by plan/execute (auto-restore on close uses
/// the same path from the UI).
#[tauri::command]
fn safe_restore(state: State<AppState>) -> Result<Vec<StepResult>, String> {
    let snapshot = {
        let guard = state.snapshot.lock().map_err(|e| e.to_string())?;
        guard.clone().ok_or("No snapshot stored — nothing to restore")?
    };
    let steps = modules::safe_apply::build_restore_commands(current_os(), &snapshot)?;
    Ok(execute_steps(&steps))
}

#[tauri::command]
fn serial_ports() -> Vec<SerialPortInfo> {
    list_serial_ports()
}

/// Start serial capture. Listen-only never transmits; active-read sends
/// only Modbus FC3 polls / BACnet MS/TP Who-Is (UI confirms first).
/// Frames stream to the UI as "serial-frame" + "serial-stats" events.
#[tauri::command]
fn serial_capture_start(
    app: AppHandle,
    state: State<AppState>,
    config: CaptureConfig,
) -> Result<CaptureStats, String> {
    let mut guard = state.capture.lock().map_err(|e| e.to_string())?;
    if let Some(old) = guard.take() {
        old.stop();
    }
    let app2 = app.clone();
    let sink: modules::serial::FrameSink = std::sync::Arc::new(move |frame, stats| {
        let _ = app2.emit("serial-frame", frame);
        let _ = app2.emit("serial-stats", stats);
    });
    let handle = start_capture(config, sink)?;
    let stats = handle.stats(true);
    *guard = Some(handle);
    Ok(stats)
}

#[tauri::command]
fn serial_capture_stop(state: State<AppState>) -> Result<CaptureStats, String> {
    let mut guard = state.capture.lock().map_err(|e| e.to_string())?;
    match guard.take() {
        Some(handle) => {
            handle.stop();
            Ok(handle.stats(false))
        }
        None => Err("Capture was not running".into()),
    }
}

/// Export captured frames as .pcapng (LINKTYPE_USER0) into the user's
/// Downloads folder (or home). Returns the written path.
#[tauri::command]
fn export_pcapng(state: State<AppState>, filename: String) -> Result<String, String> {
    let guard = state.capture.lock().map_err(|e| e.to_string())?;
    let handle = guard
        .as_ref()
        .ok_or("No capture yet — start serial capture first, then export .pcapng")?;
    let frames = handle.frames.lock().map_err(|e| e.to_string())?.clone();
    if frames.is_empty() {
        return Err("No frames captured yet".into());
    }
    let safe: String = filename
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect();
    let safe = if safe.ends_with(".pcapng") { safe } else { format!("{safe}.pcapng") };
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map_err(|_| "Could not find home folder".to_string())?;
    let downloads = std::path::Path::new(&home).join("Downloads");
    let dir = if downloads.is_dir() { downloads } else { std::path::PathBuf::from(home) };
    let path = dir.join(&safe);
    std::fs::write(&path, build_pcapng(&frames, &handle.label))
        .map_err(|e| format!("Could not write {}: {e}", path.display()))?;
    Ok(format!(
        "Wrote {} frames to {} (LINKTYPE_USER0 serial frames; open in Wireshark)",
        frames.len(),
        path.display()
    ))
}

// ------------------------------------------------------------ health / tools

#[tauri::command]
fn analyze_evidence(evidence: modules::health::Evidence) -> modules::advisor::Analysis {
    modules::advisor::analyze(&evidence)
}

#[tauri::command]
async fn retest_items(
    request: modules::advisor::RetestRequest,
) -> Result<Vec<modules::advisor::RetestResult>, String> {
    tauri::async_runtime::spawn_blocking(move || modules::advisor::retest(&request))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn watch_evaluate(
    prev: modules::advisor::WatchSnapshot,
    next: modules::advisor::WatchSnapshot,
) -> Vec<modules::advisor::WatchAlert> {
    modules::advisor::watch_evaluate(&prev, &next)
}

#[tauri::command]
async fn read_live_value(
    request: modules::values::LiveValueRequest,
) -> Result<modules::values::LiveValue, String> {
    tauri::async_runtime::spawn_blocking(move || modules::values::read_live_value(&request))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
fn subnet_calculate(
    input: String,
    contains_ip: Option<String>,
) -> Result<modules::tools::SubnetInfo, String> {
    modules::tools::subnet_calc(&input, contains_ip.as_deref())
}

#[derive(serde::Deserialize)]
struct IpToolsRequest {
    cidr: String,
    used: Vec<String>,
    reserved: Vec<String>,
    entries: Vec<modules::tools::IpMac>,
}

#[derive(Serialize)]
struct IpToolsResult {
    duplicates: Vec<modules::tools::DuplicateIp>,
    free_ips: Vec<String>,
    note: String,
}

#[tauri::command]
fn ip_tools(request: IpToolsRequest) -> Result<IpToolsResult, String> {
    Ok(IpToolsResult {
        duplicates: modules::tools::find_duplicates(&request.entries),
        free_ips: modules::tools::verify_free_ips(&modules::tools::suggest_free_ips(
            &request.cidr,
            &request.used,
            &request.reserved,
            8,
        )?),
        note: "Candidates verified silent by ARP + ping. Check reservations before assigning.".into(),
    })
}

#[tauri::command]
async fn dhcp_check() -> Result<modules::tools::DhcpResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        modules::tools::dhcp_check(Duration::from_secs(3))
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn snmp_probe(
    ip: String,
    port: u16,
    community: String,
) -> Result<modules::tools::SnmpResult, String> {
    if community.trim().is_empty() {
        return Err("Enter the SNMP read community first".into());
    }
    let addr: Ipv4Addr = ip.parse().map_err(|_| format!("Invalid switch IP: {ip}"))?;
    tauri::async_runtime::spawn_blocking(move || {
        modules::tools::snmp_probe(addr, port, &community)
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn topology_detect(
    evidence: modules::topology::TopologyEvidence,
) -> modules::topology::TopologyDetection {
    modules::topology::detect(&evidence)
}

#[tauri::command]
async fn gateway_dns_test(
    gateway: Option<String>,
    dns_name: String,
) -> Result<modules::tools::GatewayDnsResult, String> {
    let gw = match gateway {
        Some(g) if !g.trim().is_empty() => Some(
            g.trim().parse::<Ipv4Addr>().map_err(|_| format!("Invalid gateway IP: {g}"))?,
        ),
        _ => None,
    };
    tauri::async_runtime::spawn_blocking(move || modules::tools::gateway_dns_test(gw, &dns_name))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn bacnet_discovery(
    broadcast: Option<String>,
    targets: Vec<String>,
    port: u16,
) -> Result<modules::tools::BacnetDiscoveryResult, String> {
    let bcast = broadcast.and_then(|b| b.parse::<Ipv4Addr>().ok());
    let targets: Vec<Ipv4Addr> = targets.iter().filter_map(|t| t.parse().ok()).collect();
    tauri::async_runtime::spawn_blocking(move || {
        modules::tools::bacnet_discovery(bcast, &targets, port)
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn modbus_unit_scan(
    ip: String,
    port: u16,
    from: u8,
    to: u8,
) -> Result<modules::tools::ModbusUnitResult, String> {
    let addr: Ipv4Addr = ip.parse().map_err(|_| format!("Invalid IP: {ip}"))?;
    tauri::async_runtime::spawn_blocking(move || modules::tools::modbus_unit_scan(addr, port, from, to))
        .await
        .map_err(|e| e.to_string())
}

// ------------------------------------------------------------ evidence / sessions

#[tauri::command]
fn session_save(data: modules::evidence::SessionData) -> Result<String, String> {
    let dir = modules::evidence::library_dir();
    let path = dir.join(format!("session{:03}.basnet", data.meta.number));
    modules::evidence::save_session(&path, &data)?;
    Ok(path.display().to_string())
}

/// Autosave during capture/scan/watch: same WAL store, debounced in UI.
#[tauri::command]
fn session_autosave(data: modules::evidence::SessionData) -> Result<String, String> {
    session_save(data)
}

#[tauri::command]
fn session_list() -> Vec<modules::evidence::SessionSummary> {
    modules::evidence::list_sessions(&modules::evidence::library_dir())
}

#[tauri::command]
fn session_trend() -> Vec<serde_json::Value> {
    modules::evidence::health_trend(&modules::evidence::library_dir())
}

#[tauri::command]
fn session_next_number() -> u32 {
    modules::evidence::next_session_number(&modules::evidence::library_dir())
}

#[tauri::command]
fn session_open(path: String) -> Result<modules::evidence::SessionData, String> {
    modules::evidence::load_session(std::path::Path::new(&path))
}

#[tauri::command]
fn session_compare(
    old_path: String,
    current: modules::evidence::SessionData,
) -> Result<modules::evidence::CompareResult, String> {
    let old = modules::evidence::load_session(std::path::Path::new(&old_path))?;
    Ok(modules::evidence::compare_sessions(&old, &current))
}

#[tauri::command]
fn evidence_preview(
    data: modules::evidence::SessionData,
    local_stamp: String,
) -> modules::evidence::Completeness {
    modules::evidence::completeness(&data, &local_stamp)
}

#[tauri::command]
async fn evidence_export(
    request: modules::evidence::ExportRequest,
) -> Result<modules::evidence::BundleResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        modules::evidence::export_bundle(&request, &modules::evidence::evidence_root())
    })
    .await
    .map_err(|e| e.to_string())?
}

// ------------------------------------------------------------ capture driver

/// Optional capture-driver detection (Npcap / libpcap): detect + guide
/// install only. Free Npcap is never bundled (license).
#[tauri::command]
fn capture_driver_status() -> modules::capture_driver::DriverStatus {
    modules::capture_driver::driver_status()
}

/// Import a .pcap/.pcapng capture (Wireshark/tcpdump/SPAN) and decode it
/// into Section 3 timeline frames. Data arrives base64 from the file
/// picker; size limit enforced in the parser module.
#[tauri::command]
async fn import_capture(
    file_name: String,
    data_base64: String,
    utc_offset_min: i32,
) -> Result<modules::capture_driver::ImportResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        use base64::Engine;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(data_base64.as_bytes())
            .map_err(|e| format!("Could not read capture file data: {e}"))?;
        modules::capture_driver::import_capture(&file_name, &bytes, utc_offset_min)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(AppState {
            snapshot: Mutex::new(None),
            capture: Mutex::new(None),
        })
        .invoke_handler(tauri::generate_handler![
            app_info,
            list_network_interfaces,
            scan_network,
            ping_device,
            open_web_ui,
            safe_apply_plan,
            safe_apply_execute,
            safe_restore,
            serial_ports,
            serial_capture_start,
            serial_capture_stop,
            export_pcapng,
            analyze_evidence,
            retest_items,
            watch_evaluate,
            read_live_value,
            subnet_calculate,
            ip_tools,
            dhcp_check,
            snmp_probe,
            topology_detect,
            gateway_dns_test,
            bacnet_discovery,
            modbus_unit_scan,
            session_save,
            session_autosave,
            session_list,
            session_trend,
            session_next_number,
            session_open,
            session_compare,
            evidence_preview,
            evidence_export,
            capture_driver_status,
            import_capture
        ])
        .run(tauri::generate_context!())
        .expect("error while running BAS NetMap");
}
