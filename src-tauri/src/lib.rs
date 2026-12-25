//! BAS NetMap Rust backend.
//!
//! Slice 1 provides the app shell commands only. Protocol/discovery modules
//! are documented stubs for later slices; nothing here claims real-device
//! support yet. Simulator/sample data lives in the frontend for Slice 1.

pub mod modules;

use serde::Serialize;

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
        mode: "Slice 1 shell · simulator/sample data".to_string(),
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

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![app_info, simulator_status])
        .run(tauri::generate_context!())
        .expect("error while running BAS NetMap");
}
