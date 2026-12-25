//! BAS NetMap Rust backend.
//!
//! Slice 2: real IP network discovery (any laptop interface — Ethernet,
//! Wi-Fi, tethering/cellular, VPN, virtual/loopback), Safe Apply platform
//! layer, loopback simulator responders. Serial capture, full health/
//! advisor engine, PDF/session store arrive in later slices. Simulator
//! data is always labelled; nothing here claims real-device verification.

pub mod modules;

use modules::discovery::{run_scan, ScanRequest, ScanResult};
use modules::interfaces::{list_interfaces, NetInterface};
use modules::netutil::ping_once;
use modules::safe_apply::{
    current_os, execute_steps, plan_safe_apply, ConnectionSettings, SafeApplyPlan, StepResult,
};
use modules::simulator::{Simulator, SimulatorInfo};
use serde::Serialize;
use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::time::Duration;
use tauri::{AppHandle, Emitter, State};

#[derive(Serialize)]
pub struct AppInfo {
    pub name: String,
    pub version: String,
    pub mode: String,
}

#[tauri::command]
fn app_info() -> AppInfo {
    AppInfo {
        name: "BAS NetMap".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        mode: "Slice 2 · IP network discovery + simulator".to_string(),
    }
}

#[derive(Serialize)]
pub struct SimulatorStatus {
    pub enabled: bool,
    pub label: String,
}

#[tauri::command]
fn simulator_status() -> SimulatorStatus {
    SimulatorStatus {
        enabled: true,
        label: "SIMULATOR / SAMPLE DATA — not a real site".to_string(),
    }
}

pub struct AppState {
    simulator: Mutex<Option<Simulator>>,
    snapshot: Mutex<Option<ConnectionSettings>>,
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

#[tauri::command]
fn simulator_start(state: State<AppState>) -> Result<SimulatorInfo, String> {
    let mut guard = state.simulator.lock().map_err(|e| e.to_string())?;
    if let Some(sim) = guard.as_ref() {
        return Ok(sim.info());
    }
    let sim = Simulator::start().map_err(|e| format!("Simulator failed to start: {e}"))?;
    let info = sim.info();
    *guard = Some(sim);
    Ok(info)
}

#[tauri::command]
fn simulator_stop(state: State<AppState>) -> Result<String, String> {
    let mut guard = state.simulator.lock().map_err(|e| e.to_string())?;
    if let Some(sim) = guard.take() {
        sim.stop();
        Ok("Simulator stopped".into())
    } else {
        Ok("Simulator was not running".into())
    }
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

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(AppState {
            simulator: Mutex::new(None),
            snapshot: Mutex::new(None),
        })
        .invoke_handler(tauri::generate_handler![
            app_info,
            simulator_status,
            list_network_interfaces,
            scan_network,
            ping_device,
            open_web_ui,
            simulator_start,
            simulator_stop,
            safe_apply_plan,
            safe_apply_execute,
            safe_restore
        ])
        .run(tauri::generate_context!())
        .expect("error while running BAS NetMap");
}
