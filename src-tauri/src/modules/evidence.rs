//! .basnet session store (SQLite, WAL autosave), PDF evidence
//! (5 pages, vector topology, SHA-256 footer + QR), evidence bundle
//! (.pdf/.basnet/.pcapng/.csv + zip), compare/trend, completeness.
//!
//! Evidence hash definition (printed in the PDF): SHA-256 of the
//! canonical JSON evidence payload — session meta, settings, devices,
//! frames, health, advisor + tick state, notes (text + photo SHA-256),
//! timeline and value snapshots. Signature image bytes and photo bytes
//! are excluded (photo hashes are included), so the hash verifies the
//! evidence content offline from the .basnet payload.
//!
//! Timestamps: UTC milliseconds stored, plus capture UTC offset and
//! timezone label; display/filename use device-local time supplied by UI.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use super::serial::{build_pcapng, FrameRecord};

pub const SCHEMA_VERSION: i64 = 1;

// ------------------------------------------------------------------ model

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SessionMeta {
    pub name: String,
    pub area: String,
    pub engineer: String,
    pub number: u32,
    pub report_type: String,
    pub simulator: bool,
    pub created_utc_ms: i64,
    pub updated_utc_ms: i64,
    pub timezone: String,
    pub utc_offset_min: i32,
    pub health: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DeviceRecord {
    pub key: String,
    pub name: String,
    pub ip: Option<String>,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub protocol: String,
    pub zone: String, // ip | serial
    pub health: u32,
    pub detail: String,
    pub link: String, // confirmed | inferred | problem
    pub x: f64,
    pub y: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SessionFrame {
    pub id: String,
    pub ts_utc_ms: i64,
    pub utc_offset_min: i32,
    pub source: String,
    pub protocol: String,
    pub filter: String,
    pub summary: String,
    pub error: bool,
    pub group_key: String,
    pub decode: String,
    pub hex: String,
    pub explain: String,
    #[serde(default)]
    pub bookmarked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RawImage {
    pub width: u32,
    pub height: u32,
    /// RGB bytes, base64.
    pub rgb_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NoteRecord {
    pub ts_utc_ms: i64,
    pub utc_offset_min: i32,
    pub device: String,
    pub tag: String, // Observation | Fault found | Fixed | Follow-up
    pub text: String,
    #[serde(default)]
    pub photo_name: Option<String>,
    /// Original photo file bytes, base64 (stored in .basnet).
    #[serde(default)]
    pub photo_b64: Option<String>,
    /// Small RGB thumbnail for PDF embedding.
    #[serde(default)]
    pub photo_thumb: Option<RawImage>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Signature {
    pub signer: String,
    pub signed_utc_ms: i64,
    pub timezone: String,
    pub utc_offset_min: i32,
    /// Normalized [0..1] stroke polylines from the signature pad.
    #[serde(default)]
    pub strokes: Vec<Vec<[f64; 2]>>,
    /// Uploaded signature image as RGB bitmap (from canvas pixels).
    #[serde(default)]
    pub image: Option<RawImage>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SessionData {
    pub meta: SessionMeta,
    #[serde(default)]
    pub settings: Value,
    #[serde(default)]
    pub devices: Vec<DeviceRecord>,
    #[serde(default)]
    pub frames: Vec<SessionFrame>,
    #[serde(default)]
    pub health: Value,
    #[serde(default)]
    pub health_snapshots: Vec<Value>,
    #[serde(default)]
    pub advisor: Vec<Value>,
    #[serde(default)]
    pub advisor_checked: Vec<String>,
    #[serde(default)]
    pub notes: Vec<NoteRecord>,
    #[serde(default)]
    pub timeline: Vec<String>,
    #[serde(default)]
    pub value_snapshots: Vec<String>,
    #[serde(default)]
    pub include: BTreeMap<String, bool>,
    #[serde(default)]
    pub signature: Option<Signature>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionSummary {
    pub path: String,
    pub name: String,
    pub area: String,
    pub engineer: String,
    pub number: u32,
    pub report_type: String,
    pub simulator: bool,
    pub health: u32,
    pub updated_utc_ms: i64,
    pub devices: usize,
    pub frames: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Completeness {
    pub percent: u32,
    pub missing: Vec<String>,
    pub base_name: String,
    pub sha256: String,
    pub qr_payload: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CompareResult {
    pub new_devices: Vec<String>,
    pub disappeared: Vec<String>,
    pub changed: Vec<String>,
    pub ip_changed: Vec<String>,
    pub health_delta: i64,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BundleResult {
    pub base_name: String,
    pub directory: String,
    pub pdf: String,
    pub basnet: String,
    pub pcapng: String,
    pub csv: String,
    pub zip: String,
    pub sha256: String,
    pub completeness: u32,
    pub warnings: Vec<String>,
}

// ------------------------------------------------------------------ names

pub fn slug(s: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for c in s.trim().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    let out = out.trim_matches('-').to_string();
    if out.is_empty() { "NotSet".into() } else { out }
}

/// Auto timeline filename base, device-local stamp supplied by the UI:
/// 20261225_0538_TowerA-AHU-Troubleshooting_Level3-PlantRoom_Gutus_Health72_BeforeFix_Session003
pub fn base_name(meta: &SessionMeta, local_stamp: &str) -> String {
    format!(
        "{}_{}_{}_{}_Health{}_{}_Session{:03}",
        local_stamp,
        slug(&meta.name),
        slug(&meta.area),
        slug(&meta.engineer),
        meta.health,
        slug(&meta.report_type),
        meta.number
    )
}

// ------------------------------------------------------------------ hash

fn photo_hash(note: &NoteRecord) -> Option<String> {
    note.photo_b64.as_ref().map(|b| {
        let bytes = B64.decode(b).unwrap_or_default();
        hex(&Sha256::digest(&bytes))
    })
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Canonical evidence payload (see module docs for the definition).
pub fn evidence_payload(data: &SessionData) -> Value {
    json!({
        "meta": {
            "name": data.meta.name, "area": data.meta.area,
            "engineer": data.meta.engineer, "number": data.meta.number,
            "report_type": data.meta.report_type,
            "simulator": data.meta.simulator,
            "created_utc_ms": data.meta.created_utc_ms,
            "timezone": data.meta.timezone,
            "utc_offset_min": data.meta.utc_offset_min,
            "health": data.meta.health,
        },
        "settings": data.settings,
        "devices": data.devices,
        "frames": data.frames,
        "health": data.health,
        "health_snapshots": data.health_snapshots,
        "advisor": data.advisor,
        "advisor_checked": data.advisor_checked,
        "notes": data.notes.iter().map(|n| json!({
            "ts_utc_ms": n.ts_utc_ms, "utc_offset_min": n.utc_offset_min,
            "device": n.device, "tag": n.tag, "text": n.text,
            "photo_name": n.photo_name, "photo_sha256": photo_hash(n),
        })).collect::<Vec<_>>(),
        "timeline": data.timeline,
        "value_snapshots": data.value_snapshots,
        "signature": data.signature.as_ref().map(|s| json!({
            "signer": s.signer, "signed_utc_ms": s.signed_utc_ms,
            "timezone": s.timezone, "utc_offset_min": s.utc_offset_min,
        })),
    })
}

pub fn evidence_sha256(data: &SessionData) -> String {
    let canonical = serde_json::to_string(&evidence_payload(data)).unwrap_or_default();
    hex(&Sha256::digest(canonical.as_bytes()))
}

pub fn qr_payload(data: &SessionData, base: &str, sha: &str) -> String {
    format!(
        "BASNETMAP1|session={:03}|health={}|sha256={}|file={}.pdf",
        data.meta.number, data.meta.health, sha, base
    )
}

// ------------------------------------------------------------ completeness

/// Weighted completeness over the *selected* include toggles. Missing
/// signature warns but never blocks export (approved design).
pub fn completeness(data: &SessionData, local_stamp: &str) -> Completeness {
    let inc = |k: &str| data.include.get(k).copied().unwrap_or(true);
    let mut total = 0u32;
    let mut got = 0u32;
    let mut missing = Vec::new();
    let mut item = |selected: bool, weight: u32, present: bool, label: &str| {
        if selected {
            total += weight;
            if present {
                got += weight;
            } else {
                missing.push(label.to_string());
            }
        }
    };
    item(inc("health"), 20, !data.health.is_null(), "health analysis");
    item(inc("topology"), 15, !data.devices.is_empty(), "topology devices");
    item(inc("inventory"), 15, !data.devices.is_empty(), "device inventory");
    item(
        inc("frames"),
        15,
        data.frames.iter().any(|f| f.bookmarked),
        "bookmarked evidence frames",
    );
    item(inc("checklist"), 10, !data.advisor.is_empty(), "advisor checklist");
    item(inc("notes"), 10, !data.notes.is_empty(), "notes/photos");
    item(inc("timeline"), 10, !data.timeline.is_empty(), "auto timeline");
    item(inc("signoff"), 5, data.signature.as_ref().is_some_and(|sig| sig.strokes.iter().any(|st| st.len() > 1) || sig.image.as_ref().is_some_and(|i| i.width > 0 && i.height > 0)), "engineer signature");
    if data.meta.name.trim().is_empty() { missing.push("session name".into()); }
    if data.meta.area.trim().is_empty() { missing.push("area/location".into()); }
    if data.meta.engineer.trim().is_empty() { missing.push("engineer name".into()); }
    let percent = if total == 0 { 100 } else { got * 100 / total };
    let base = base_name(&data.meta, local_stamp);
    let sha = evidence_sha256(data);
    Completeness {
        percent,
        missing,
        qr_payload: qr_payload(data, &base, &sha),
        base_name: base,
        sha256: sha,
    }
}

// ------------------------------------------------------------ session store

pub fn library_dir() -> PathBuf {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".into());
    let docs = Path::new(&home).join("Documents");
    let root = if docs.is_dir() { docs } else { PathBuf::from(home) };
    root.join("BAS NetMap").join("Sessions")
}

pub fn evidence_root() -> PathBuf {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".into());
    let docs = Path::new(&home).join("Documents");
    let root = if docs.is_dir() { docs } else { PathBuf::from(home) };
    root.join("BAS NetMap").join("Evidence")
}

fn open_db(path: &Path) -> Result<Connection, String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let conn = Connection::open(path).map_err(|e| e.to_string())?;
    // WAL = crash-safe autosave; a killed app leaves a recoverable file.
    let _ = conn.pragma_update(None, "journal_mode", "WAL");
    let _ = conn.pragma_update(None, "synchronous", "NORMAL");
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
         CREATE TABLE IF NOT EXISTS session(id INTEGER PRIMARY KEY CHECK(id=1), json TEXT);
         CREATE TABLE IF NOT EXISTS devices(key TEXT PRIMARY KEY, json TEXT);
         CREATE TABLE IF NOT EXISTS frames(id TEXT PRIMARY KEY, ts_utc_ms INTEGER, json TEXT);
         CREATE TABLE IF NOT EXISTS health_snapshots(idx INTEGER PRIMARY KEY, json TEXT);
         CREATE TABLE IF NOT EXISTS advisor(id TEXT PRIMARY KEY, json TEXT, checked INTEGER);
         CREATE TABLE IF NOT EXISTS notes(idx INTEGER PRIMARY KEY, json TEXT, photo BLOB);
         CREATE TABLE IF NOT EXISTS timeline(idx INTEGER PRIMARY KEY, text TEXT);
         CREATE TABLE IF NOT EXISTS signature(id INTEGER PRIMARY KEY CHECK(id=1), json TEXT);",
    )
    .map_err(|e| e.to_string())?;
    Ok(conn)
}

/// Save (or autosave) a session to a .basnet SQLite file. Transactional:
/// readers never see a half-written session.
pub fn save_session(path: &Path, data: &SessionData) -> Result<(), String> {
    let mut conn = open_db(path)?;
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    let put = |k: &str, v: String| -> Result<(), String> {
        tx.execute(
            "INSERT INTO meta(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=?2",
            params![k, v],
        )
        .map(|_| ())
        .map_err(|e| e.to_string())
    };
    put("schema_version", SCHEMA_VERSION.to_string())?;
    put("format", "basnet".into())?;
    put("sha256", evidence_sha256(data))?;
    // Full payload minus photo bytes (photos live as BLOBs in notes).
    let mut stored = data.clone();
    for n in &mut stored.notes {
        n.photo_b64 = None;
    }
    tx.execute(
        "INSERT INTO session(id,json) VALUES(1,?1) ON CONFLICT(id) DO UPDATE SET json=?1",
        params![serde_json::to_string(&stored).map_err(|e| e.to_string())?],
    )
    .map_err(|e| e.to_string())?;
    for table in ["devices", "frames", "health_snapshots", "advisor", "notes", "timeline"] {
        tx.execute(&format!("DELETE FROM {table}"), [])
            .map_err(|e| e.to_string())?;
    }
    for d in &data.devices {
        tx.execute(
            "INSERT INTO devices(key,json) VALUES(?1,?2)",
            params![d.key, serde_json::to_string(d).map_err(|e| e.to_string())?],
        )
        .map_err(|e| e.to_string())?;
    }
    for f in &data.frames {
        tx.execute(
            "INSERT OR REPLACE INTO frames(id,ts_utc_ms,json) VALUES(?1,?2,?3)",
            params![f.id, f.ts_utc_ms, serde_json::to_string(f).map_err(|e| e.to_string())?],
        )
        .map_err(|e| e.to_string())?;
    }
    for (i, s) in data.health_snapshots.iter().enumerate() {
        tx.execute(
            "INSERT INTO health_snapshots(idx,json) VALUES(?1,?2)",
            params![i as i64, s.to_string()],
        )
        .map_err(|e| e.to_string())?;
    }
    for a in &data.advisor {
        let id = a.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let checked = data.advisor_checked.contains(&id) as i64;
        tx.execute(
            "INSERT OR REPLACE INTO advisor(id,json,checked) VALUES(?1,?2,?3)",
            params![id, a.to_string(), checked],
        )
        .map_err(|e| e.to_string())?;
    }
    for (i, n) in data.notes.iter().enumerate() {
        let mut nj = n.clone();
        let photo = n.photo_b64.as_ref().and_then(|b| B64.decode(b).ok());
        nj.photo_b64 = None;
        tx.execute(
            "INSERT INTO notes(idx,json,photo) VALUES(?1,?2,?3)",
            params![
                i as i64,
                serde_json::to_string(&nj).map_err(|e| e.to_string())?,
                photo
            ],
        )
        .map_err(|e| e.to_string())?;
    }
    for (i, t) in data.timeline.iter().enumerate() {
        tx.execute(
            "INSERT INTO timeline(idx,text) VALUES(?1,?2)",
            params![i as i64, t],
        )
        .map_err(|e| e.to_string())?;
    }
    match &data.signature {
        Some(sig) => tx
            .execute(
                "INSERT INTO signature(id,json) VALUES(1,?1) ON CONFLICT(id) DO UPDATE SET json=?1",
                params![serde_json::to_string(sig).map_err(|e| e.to_string())?],
            )
            .map(|_| ())
            .map_err(|e| e.to_string())?,
        None => tx
            .execute("DELETE FROM signature", [])
            .map(|_| ())
            .map_err(|e| e.to_string())?,
    }
    tx.commit().map_err(|e| e.to_string())?;
    // Checkpoint WAL into the main file so the .basnet is self-contained
    // when copied/zipped (autosave crash-safety is kept during capture).
    let _ = conn.pragma_update(None, "wal_checkpoint", "TRUNCATE");
    Ok(())
}

pub fn load_session(path: &Path) -> Result<SessionData, String> {
    if !path.is_file() {
        return Err(format!("Session file not found: {}", path.display()));
    }
    let conn = Connection::open(path).map_err(|e| e.to_string())?;
    let version: Option<String> = conn
        .query_row("SELECT value FROM meta WHERE key='schema_version'", [], |r| r.get(0))
        .ok();
    match version.as_deref() {
        Some(v) if v.parse::<i64>().unwrap_or(0) <= SCHEMA_VERSION => {}
        _ => return Err("Not a supported .basnet session file".into()),
    }
    let json: String = conn
        .query_row("SELECT json FROM session WHERE id=1", [], |r| r.get(0))
        .map_err(|e| format!("Corrupt session file: {e}"))?;
    let mut data: SessionData =
        serde_json::from_str(&json).map_err(|e| format!("Corrupt session payload: {e}"))?;
    // Re-attach original photo bytes from BLOBs.
    let mut stmt = conn
        .prepare("SELECT idx, photo FROM notes ORDER BY idx")
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, Option<Vec<u8>>>(1)?))
        })
        .map_err(|e| e.to_string())?;
    for row in rows {
        let (idx, photo) = row.map_err(|e| e.to_string())?;
        if let (Some(note), Some(bytes)) = (data.notes.get_mut(idx as usize), photo) {
            note.photo_b64 = Some(B64.encode(bytes));
        }
    }
    Ok(data)
}

pub fn list_sessions(dir: &Path) -> Vec<SessionSummary> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else { return out };
    for e in entries.flatten() {
        let p = e.path();
        if p.extension().and_then(|x| x.to_str()) != Some("basnet") {
            continue;
        }
        if let Ok(d) = load_session(&p) {
            out.push(SessionSummary {
                path: p.display().to_string(),
                name: d.meta.name,
                area: d.meta.area,
                engineer: d.meta.engineer,
                number: d.meta.number,
                report_type: d.meta.report_type,
                simulator: d.meta.simulator,
                health: d.meta.health,
                updated_utc_ms: d.meta.updated_utc_ms,
                devices: d.devices.len(),
                frames: d.frames.len(),
            });
        }
    }
    out.sort_by(|a, b| b.updated_utc_ms.cmp(&a.updated_utc_ms));
    out
}

/// Health trend across the library, oldest → newest.
pub fn health_trend(dir: &Path) -> Vec<Value> {
    let mut sessions = list_sessions(dir);
    sessions.reverse();
    sessions
        .iter()
        .map(|s| json!({"number": s.number, "name": s.name, "health": s.health, "updated_utc_ms": s.updated_utc_ms}))
        .collect()
}

pub fn next_session_number(dir: &Path) -> u32 {
    list_sessions(dir).iter().map(|s| s.number).max().unwrap_or(0) + 1
}

// ---------------------------------------------------------------- compare

fn device_identity(d: &DeviceRecord) -> String {
    // Same equipment across sessions: MAC first, then BACnet/serial key,
    // then name. IP alone is not identity (that is what IP-change detects).
    if let Some(mac) = &d.mac {
        return format!("mac:{}", mac.to_lowercase());
    }
    if d.zone == "serial" {
        return format!("serial:{}", d.key);
    }
    format!("name:{}", d.name.to_lowercase())
}

pub fn compare_sessions(old: &SessionData, new: &SessionData) -> CompareResult {
    let old_map: BTreeMap<String, &DeviceRecord> =
        old.devices.iter().map(|d| (device_identity(d), d)).collect();
    let new_map: BTreeMap<String, &DeviceRecord> =
        new.devices.iter().map(|d| (device_identity(d), d)).collect();
    let mut r = CompareResult {
        new_devices: vec![],
        disappeared: vec![],
        changed: vec![],
        ip_changed: vec![],
        health_delta: new.meta.health as i64 - old.meta.health as i64,
        summary: String::new(),
    };
    for (id, d) in &new_map {
        match old_map.get(id) {
            None => r.new_devices.push(format!("{} ({})", d.name, d.ip.clone().unwrap_or_default())),
            Some(o) => {
                if o.ip != d.ip {
                    r.ip_changed.push(format!(
                        "{}: {} → {}",
                        d.name,
                        o.ip.clone().unwrap_or_else(|| "-".into()),
                        d.ip.clone().unwrap_or_else(|| "-".into())
                    ));
                } else if o.health != d.health || o.protocol != d.protocol || o.detail != d.detail {
                    r.changed.push(format!(
                        "{}: health {} → {}",
                        d.name, o.health, d.health
                    ));
                }
            }
        }
    }
    for (id, d) in &old_map {
        if !new_map.contains_key(id) {
            r.disappeared
                .push(format!("{} ({})", d.name, d.ip.clone().unwrap_or_default()));
        }
    }
    r.summary = format!(
        "Health {} → {} ({:+}) · {} new · {} disappeared · {} changed · {} IP-changed",
        old.meta.health,
        new.meta.health,
        r.health_delta,
        r.new_devices.len(),
        r.disappeared.len(),
        r.changed.len(),
        r.ip_changed.len()
    );
    r
}

// ------------------------------------------------------------------- csv

fn csv_cell(s: &str) -> String {
    if s.contains([',', '"', '\n']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

pub fn devices_csv(data: &SessionData) -> String {
    let mut out =
        String::from("name,ip,mac,vendor,protocol,zone,health,link,detail\n");
    for d in &data.devices {
        out.push_str(
            &[
                d.name.clone(),
                d.ip.clone().unwrap_or_default(),
                d.mac.clone().unwrap_or_default(),
                d.vendor.clone().unwrap_or_default(),
                d.protocol.clone(),
                d.zone.clone(),
                d.health.to_string(),
                d.link.clone(),
                d.detail.clone(),
            ]
            .iter()
            .map(|c| csv_cell(c))
            .collect::<Vec<_>>()
            .join(","),
        );
        out.push('\n');
    }
    out
}

// ---------------------------------------------------------------- bundle

#[derive(Debug, Clone, Deserialize)]
pub struct ExportRequest {
    pub data: SessionData,
    /// Device-local stamp YYYYMMDD_HHMM from the UI clock.
    pub local_stamp: String,
    /// Device-local YYYY/MM for Evidence filing.
    pub local_year: String,
    pub local_month: String,
    pub local_time_label: String,
}

pub fn export_bundle(req: &ExportRequest, root: &Path) -> Result<BundleResult, String> {
    let data = &req.data;
    let comp = completeness(data, &req.local_stamp);
    let site = slug(if data.meta.area.is_empty() { &data.meta.name } else { &data.meta.area });
    let dir = root.join(&req.local_year).join(&req.local_month).join(&site);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let base = &comp.base_name;
    let pdf_path = dir.join(format!("{base}.pdf"));
    let basnet_path = dir.join(format!("{base}.basnet"));
    let pcapng_path = dir.join(format!("{base}.pcapng"));
    let csv_path = dir.join(format!("{base}.csv"));
    let zip_path = dir.join(format!("{base}.zip"));

    let pdf = build_pdf(data, &comp, &req.local_time_label);
    std::fs::write(&pdf_path, &pdf).map_err(|e| e.to_string())?;
    save_session(&basnet_path, data)?;
    let frames: Vec<FrameRecord> = data
        .frames
        .iter()
        .map(|f| FrameRecord {
            id: f.id.clone(),
            ts_utc_ms: f.ts_utc_ms,
            utc_offset_min: f.utc_offset_min,
            source: f.source.clone(),
            protocol: f.protocol.clone(),
            filter: f.filter.clone(),
            summary: f.summary.clone(),
            error: f.error,
            group_key: f.group_key.clone(),
            decode: f.decode.clone(),
            hex: f.hex.clone(),
            explain: f.explain.clone(),
            raw: parse_hex(&f.hex),
        })
        .collect();
    std::fs::write(
        &pcapng_path,
        build_pcapng(&frames, &format!("BAS NetMap session {:03}", data.meta.number)),
    )
    .map_err(|e| e.to_string())?;
    std::fs::write(&csv_path, devices_csv(data)).map_err(|e| e.to_string())?;

    // One zip with the same-basename bundle.
    let zip_file = std::fs::File::create(&zip_path).map_err(|e| e.to_string())?;
    let mut zip = zip::ZipWriter::new(zip_file);
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for p in [&pdf_path, &basnet_path, &pcapng_path, &csv_path] {
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        zip.start_file(name, opts).map_err(|e| e.to_string())?;
        zip.write_all(&std::fs::read(p).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    }
    zip.finish().map_err(|e| e.to_string())?;

    let mut warnings = Vec::new();
    if comp.percent < 100 {
        warnings.push(format!(
            "Evidence completeness {}% — missing: {}",
            comp.percent,
            comp.missing.join(", ")
        ));
    }
    if data.meta.simulator {
        warnings.push("SIMULATOR session — sample data, not a real site.".into());
    }
    Ok(BundleResult {
        base_name: base.clone(),
        directory: dir.display().to_string(),
        pdf: pdf_path.display().to_string(),
        basnet: basnet_path.display().to_string(),
        pcapng: pcapng_path.display().to_string(),
        csv: csv_path.display().to_string(),
        zip: zip_path.display().to_string(),
        sha256: comp.sha256,
        completeness: comp.percent,
        warnings,
    })
}

fn parse_hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .filter_map(|t| u8::from_str_radix(t, 16).ok())
        .collect()
}

// ------------------------------------------------------------------- pdf
// Minimal vector PDF writer (equivalent of printpdf for our fixed layout):
// Helvetica text, lines/rects/circles, QR modules, RGB image XObjects.
// Streams are uncompressed so evidence text stays inspectable.

struct Page {
    ops: String,
    images: Vec<RawImage>,
}

impl Page {
    fn new() -> Self {
        Page { ops: String::new(), images: vec![] }
    }
    fn text(&mut self, x: f64, y: f64, size: f64, bold: bool, s: &str) {
        let font = if bold { "F2" } else { "F1" };
        self.ops.push_str(&format!(
            "BT /{font} {size:.1} Tf {x:.1} {y:.1} Td ({}) Tj ET\n",
            pdf_escape(&truncate(s, 118))
        ));
    }
    fn wrap(&mut self, x: f64, mut y: f64, size: f64, bold: bool, s: &str, width: usize, leading: f64) -> f64 {
        for line in wrap_text(s, width) {
            self.text(x, y, size, bold, &line);
            y -= leading;
        }
        y
    }
    fn line(&mut self, x1: f64, y1: f64, x2: f64, y2: f64, w: f64, gray: f64) {
        self.ops.push_str(&format!(
            "{gray:.2} G {w:.1} w {x1:.1} {y1:.1} m {x2:.1} {y2:.1} l S\n"
        ));
    }
    fn rect(&mut self, x: f64, y: f64, w: f64, h: f64, fill: Option<(f64, f64, f64)>) {
        match fill {
            Some((r, g, b)) => self.ops.push_str(&format!(
                "{r:.2} {g:.2} {b:.2} rg {x:.1} {y:.1} {w:.1} {h:.1} re f\n0 0 0 rg\n"
            )),
            None => self.ops.push_str(&format!(
                "0.6 G 0.7 w {x:.1} {y:.1} {w:.1} {h:.1} re S\n"
            )),
        }
    }
    fn circle(&mut self, cx: f64, cy: f64, r: f64, fill: (f64, f64, f64)) {
        let k = 0.5523 * r;
        self.ops.push_str(&format!(
            "{:.2} {:.2} {:.2} rg {:.1} {:.1} m {:.1} {:.1} {:.1} {:.1} {:.1} {:.1} c {:.1} {:.1} {:.1} {:.1} {:.1} {:.1} c {:.1} {:.1} {:.1} {:.1} {:.1} {:.1} c {:.1} {:.1} {:.1} {:.1} {:.1} {:.1} c f\n0 0 0 rg\n",
            fill.0, fill.1, fill.2,
            cx + r, cy,
            cx + r, cy + k, cx + k, cy + r, cx, cy + r,
            cx - k, cy + r, cx - r, cy + k, cx - r, cy,
            cx - r, cy - k, cx - k, cy - r, cx, cy - r,
            cx + k, cy - r, cx + r, cy - k, cx + r, cy,
        ));
    }
    fn image(&mut self, img: &RawImage, x: f64, y: f64, w: f64, h: f64) {
        let idx = self.images.len();
        self.images.push(img.clone());
        self.ops.push_str(&format!(
            "q {w:.1} 0 0 {h:.1} {x:.1} {y:.1} cm /Im{idx} Do Q\n"
        ));
    }
}

fn pdf_escape(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '(' => "\\(".to_string(),
            ')' => "\\)".to_string(),
            '\\' => "\\\\".to_string(),
            c if (c as u32) < 128 && !c.is_control() => c.to_string(),
            '♥' => "Health ".to_string(),
            '★' => "*".to_string(),
            '✓' => "OK".to_string(),
            '✗' => "X".to_string(),
            '→' => "->".to_string(),
            '·' => "-".to_string(),
            '—' | '–' => "-".to_string(),
            '°' => "deg".to_string(),
            _ => "?".to_string(),
        })
        .collect()
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}...", s.chars().take(n.saturating_sub(3)).collect::<String>())
    }
}

fn wrap_text(s: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut cur = String::new();
    for word in s.split_whitespace() {
        if cur.len() + word.len() + 1 > width && !cur.is_empty() {
            lines.push(cur);
            cur = word.to_string();
        } else {
            if !cur.is_empty() {
                cur.push(' ');
            }
            cur.push_str(word);
        }
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

fn health_color(h: u32) -> (f64, f64, f64) {
    if h >= 85 {
        (0.13, 0.62, 0.25)
    } else if h >= 65 {
        (0.85, 0.62, 0.08)
    } else if h >= 40 {
        (0.88, 0.42, 0.10)
    } else {
        (0.80, 0.15, 0.15)
    }
}

fn fmt_utc(ms: i64, offset_min: i32) -> String {
    // Civil-from-days conversion, no chrono dependency.
    let local = ms + offset_min as i64 * 60_000;
    let days = local.div_euclid(86_400_000);
    let rem = local.rem_euclid(86_400_000);
    let (h, mi, sec) = (rem / 3_600_000, (rem % 3_600_000) / 60_000, (rem % 60_000) / 1000);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {h:02}:{mi:02}:{sec:02}")
}

fn offset_label(min: i32) -> String {
    let sign = if min >= 0 { "+" } else { "-" };
    format!("UTC{}{}:{:02}", sign, min.abs() / 60, min.abs() % 60)
}

/// Build the approved 5-page evidence PDF.
pub fn build_pdf(data: &SessionData, comp: &Completeness, local_time_label: &str) -> Vec<u8> {
    let inc = |k: &str| data.include.get(k).copied().unwrap_or(true);
    let meta = &data.meta;
    let mut pages: Vec<Page> = Vec::new();

    // ---- Page 1: cover, health, executive summary, QR
    let mut p = Page::new();
    p.rect(0.0, 742.0, 595.0, 100.0, Some((0.05, 0.12, 0.25)));
    p.ops.push_str("1 1 1 rg\n");
    p.text(42.0, 800.0, 24.0, true, "BAS NetMap - Evidence Report");
    p.text(42.0, 778.0, 12.0, false, &format!("{}  |  {}", meta.name, meta.report_type));
    p.text(42.0, 760.0, 10.0, false, "Evidence from real scan/capture");
    p.ops.push_str("0 0 0 rg\n");
    let mut y = 712.0;
    for (k, v) in [
        ("Area / location", meta.area.clone()),
        ("Engineer", meta.engineer.clone()),
        ("Session", format!("#{:03}  {}", meta.number, meta.report_type)),
        ("Exported (device local)", local_time_label.to_string()),
        ("Timezone", format!("{} ({})", meta.timezone, offset_label(meta.utc_offset_min))),
        ("Session start (local)", fmt_utc(meta.created_utc_ms, meta.utc_offset_min)),
        ("Devices / frames", format!("{} devices, {} frames, {} bookmarked", data.devices.len(), data.frames.len(), data.frames.iter().filter(|f| f.bookmarked).count())),
        ("Evidence completeness", format!("{}%{}", comp.percent, if comp.missing.is_empty() { String::new() } else { format!(" - missing: {}", comp.missing.join(", ")) })),
    ] {
        p.text(42.0, y, 10.0, true, k);
        p.text(210.0, y, 10.0, false, &v);
        y -= 20.0;
    }
    y -= 12.0;
    let (r, g, b) = health_color(meta.health);
    p.circle(95.0, y - 28.0, 42.0, (r, g, b));
    p.ops.push_str("1 1 1 rg\n");
    p.text(72.0, y - 36.0, 26.0, true, &meta.health.to_string());
    p.ops.push_str("0 0 0 rg\n");
    p.text(155.0, y - 8.0, 13.0, true, &format!("Communication health {} / 100", meta.health));
    let label = data.health.get("label").and_then(|v| v.as_str()).unwrap_or("");
    let ip = data.health.get("ip_score").and_then(|v| v.as_u64());
    let ser = data.health.get("serial_score").and_then(|v| v.as_u64());
    p.text(155.0, y - 28.0, 10.0, false, &format!(
        "{}  |  IP Network {}  |  Serial RS-485 {}  |  confidence {}",
        label,
        ip.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
        ser.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
        data.health.get("confidence").and_then(|v| v.as_str()).unwrap_or("-")
    ));
    y -= 105.0;
    p.text(42.0, y, 13.0, true, "Executive summary");
    y -= 18.0;
    let crit = data.advisor.iter().filter(|a| a.get("priority").and_then(|v| v.as_str()) == Some("CRITICAL")).count();
    let summary = format!(
        "{} device(s) inventoried, {} frame(s) captured ({} errors). {} advisor item(s), {} critical, {} ticked complete. Health is a weighted heuristic index for before/after and visit-to-visit comparison, not an absolute standard.",
        data.devices.len(),
        data.frames.len(),
        data.frames.iter().filter(|f| f.error).count(),
        data.advisor.len(),
        crit,
        data.advisor_checked.len()
    );
    y = p.wrap(42.0, y, 10.0, false, &summary, 96, 15.0);
    y -= 14.0;
    // QR hash verification (offline).
    if let Ok(code) = qrcode::QrCode::new(comp.qr_payload.as_bytes()) {
        let colors = code.to_colors();
        let n = (colors.len() as f64).sqrt() as usize;
        if n > 0 {
            let size = 118.0;
            let cell = size / n as f64;
            p.rect(42.0, y - size, size, size, Some((1.0, 1.0, 1.0)));
            for (i, c) in colors.iter().enumerate() {
                if *c == qrcode::Color::Dark {
                    let cx = 42.0 + (i % n) as f64 * cell;
                    let cy = y - ((i / n) as f64 + 1.0) * cell;
                    p.rect(cx, cy, cell + 0.4, cell + 0.4, Some((0.0, 0.0, 0.0)));
                }
            }
        }
    }
    p.text(178.0, y - 14.0, 11.0, true, "Verify evidence hash offline");
    let mut qy = y - 34.0;
    qy = p.wrap(178.0, qy, 8.5, false, &format!("SHA-256 {}", comp.sha256), 62, 12.0);
    qy = p.wrap(178.0, qy, 8.5, false,
        "Hash of canonical JSON evidence payload (meta, settings, devices, frames, health, advisor, notes+photo hashes, timeline, value snapshots). Scan QR or recompute from the .basnet payload.", 62, 12.0);
    let _ = qy;
    pages.push(p);

    // ---- Page 2: deduction waterfall + topology
    let mut p = Page::new();
    p.text(42.0, 800.0, 16.0, true, "Health deduction waterfall + topology");
    let mut y = 772.0;
    if inc("health") {
        if let Some(deds) = data.health.get("deductions").and_then(|v| v.as_array()) {
            if deds.is_empty() {
                p.text(42.0, y, 10.0, false, "No deductions - clean evidence.");
                y -= 16.0;
            }
            for d in deds.iter().take(12) {
                let points = d.get("points").and_then(|v| v.as_u64()).unwrap_or(0);
                let label = d.get("label").and_then(|v| v.as_str()).unwrap_or("");
                let ev = d.get("evidence").and_then(|v| v.as_str()).unwrap_or("");
                p.text(42.0, y, 9.5, false, &format!("-{}  {}", points, label));
                p.rect(330.0, y - 2.0, (points as f64 * 6.0).min(180.0), 8.0, Some((0.85, 0.35, 0.15)));
                y -= 13.0;
                p.text(58.0, y, 8.0, false, ev);
                y -= 15.0;
            }
        } else {
            p.text(42.0, y, 10.0, false, "Health analysis not captured in this session.");
            y -= 16.0;
        }
    } else {
        p.text(42.0, y, 10.0, false, "Health/waterfall excluded by engineer toggle.");
        y -= 16.0;
    }
    y -= 10.0;
    p.text(42.0, y, 13.0, true, "Topology (IP NETWORK + RS-485)");
    y -= 14.0;
    let top = y;
    let height = 300.0;
    p.rect(42.0, top - height, 511.0, height, None);
    p.line(42.0, top - height * 0.62, 553.0, top - height * 0.62, 0.7, 0.6);
    p.text(50.0, top - 16.0, 9.0, true, "IP NETWORK");
    p.text(50.0, top - height * 0.62 - 16.0, 9.0, true, "RS-485 SERIAL BUS");
    if inc("topology") {
        // Hub + links first, nodes on top. Solid=confirmed, dashed=inferred/problem.
        let hub = (297.0, top - height * 0.34);
        for d in &data.devices {
            let nx = 42.0 + (d.x.clamp(2.0, 98.0) / 100.0) * 511.0;
            let ny = top - (d.y.clamp(4.0, 96.0) / 100.0) * height;
            let anchor = if d.zone == "serial" { (297.0, top - height * 0.82) } else { hub };
            if d.link == "confirmed" {
                p.line(anchor.0, anchor.1, nx, ny, 1.2, 0.25);
            } else {
                let dash = if d.link == "problem" { "0.8 0.15 0.15 RG" } else { "0.55 G" };
                p.ops.push_str(&format!(
                    "{dash} 0.9 w [5 4] 0 d {:.1} {:.1} m {:.1} {:.1} l S [] 0 d\n",
                    anchor.0, anchor.1, nx, ny
                ));
            }
        }
        p.circle(hub.0, hub.1, 10.0, (0.1, 0.25, 0.55));
        p.text(hub.0 - 34.0, hub.1 - 24.0, 8.0, true, "Switch / gateway");
        p.line(70.0, top - height * 0.82, 525.0, top - height * 0.82, 2.0, 0.3);
        for d in &data.devices {
            let nx = 42.0 + (d.x.clamp(2.0, 98.0) / 100.0) * 511.0;
            let ny = top - (d.y.clamp(4.0, 96.0) / 100.0) * height;
            p.circle(nx, ny, 13.0, health_color(d.health));
            p.ops.push_str("1 1 1 rg\n");
            p.text(nx - 9.0, ny - 3.5, 8.0, true, &d.health.to_string());
            p.ops.push_str("0 0 0 rg\n");
            p.text(nx - 38.0, ny - 26.0, 7.5, false, &truncate(&d.name, 22));
        }
    } else {
        p.text(60.0, top - 60.0, 10.0, false, "Topology excluded by engineer toggle.");
    }
    p.text(42.0, top - height - 20.0, 8.5, false,
        "Solid = SNMP-confirmed cabling, faded dashed = inferred, red dashed = problem. Unmanaged-switch topology is inferred.");
    pages.push(p);

    // ---- Page 3: device inventory
    let mut p = Page::new();
    p.text(42.0, 800.0, 16.0, true, "Device inventory");
    let mut y = 772.0;
    if inc("inventory") {
        for d in data.devices.iter().take(26) {
            p.circle(52.0, y + 3.0, 6.0, health_color(d.health));
            p.text(66.0, y, 9.5, true, &format!("{}  health {}", d.name, d.health));
            y -= 13.0;
            let line = format!(
                "{}  {}  {}  {}  link {}",
                d.ip.clone().unwrap_or_else(|| "serial".into()),
                d.mac.clone().unwrap_or_default(),
                d.vendor.clone().unwrap_or_default(),
                d.protocol,
                d.link
            );
            p.text(66.0, y, 8.5, false, &line);
            y -= 12.0;
            p.text(66.0, y, 8.0, false, &d.detail);
            y -= 19.0;
            if y < 70.0 { break; }
        }
        if data.devices.len() > 26 {
            p.text(42.0, y, 9.0, false, &format!("+ {} more device(s) in .basnet / .csv", data.devices.len() - 26));
        }
        if data.devices.is_empty() {
            p.text(42.0, y, 10.0, false, "No devices captured.");
        }
    } else {
        p.text(42.0, y, 10.0, false, "Inventory excluded by engineer toggle.");
    }
    pages.push(p);

    // ---- Page 4: bookmarked frames + checklist + notes/photos
    let mut p = Page::new();
    p.text(42.0, 800.0, 16.0, true, "Evidence frames + advisor checklist");
    let mut y = 772.0;
    if inc("frames") {
        let marked: Vec<&SessionFrame> = data.frames.iter().filter(|f| f.bookmarked).collect();
        if marked.is_empty() {
            p.text(42.0, y, 10.0, false, "No bookmarked frames selected.");
            y -= 16.0;
        }
        for f in marked.iter().take(8) {
            p.text(42.0, y, 9.5, true, &format!("* {}  {}  {}", fmt_utc(f.ts_utc_ms, f.utc_offset_min), f.protocol, f.summary));
            y -= 13.0;
            y = p.wrap(58.0, y, 8.0, false, &f.decode, 100, 11.0);
            p.text(58.0, y, 7.5, false, &format!("hex {}", truncate(&f.hex, 90)));
            y -= 18.0;
            if y < 320.0 { break; }
        }
    } else {
        p.text(42.0, y, 10.0, false, "Bookmarked frames excluded by engineer toggle.");
        y -= 16.0;
    }
    y -= 8.0;
    p.text(42.0, y, 13.0, true, "Troubleshooter advisor checklist");
    y -= 18.0;
    if inc("checklist") {
        for a in data.advisor.iter().take(10) {
            let id = a.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let done = data.advisor_checked.iter().any(|c| c == id);
            p.text(42.0, y, 9.5, false, &format!(
                "[{}] {} {} (+{} health)",
                if done { "x" } else { " " },
                a.get("priority").and_then(|v| v.as_str()).unwrap_or(""),
                a.get("title").and_then(|v| v.as_str()).unwrap_or(""),
                a.get("gain").and_then(|v| v.as_u64()).unwrap_or(0)
            ));
            y -= 15.0;
            if y < 150.0 { break; }
        }
        if data.advisor.is_empty() {
            p.text(42.0, y, 10.0, false, "No advisor items - clean evidence.");
            y -= 16.0;
        }
    } else {
        p.text(42.0, y, 10.0, false, "Checklist excluded by engineer toggle.");
        y -= 16.0;
    }
    if inc("notes") && !data.notes.is_empty() {
        y -= 6.0;
        p.text(42.0, y, 13.0, true, "Notes / photos");
        y -= 18.0;
        for n in data.notes.iter().take(5) {
            p.text(42.0, y, 9.0, false, &format!(
                "{} [{}] {}: {}",
                fmt_utc(n.ts_utc_ms, n.utc_offset_min), n.tag, n.device, n.text
            ));
            y -= 14.0;
            if let Some(thumb) = &n.photo_thumb {
                if thumb.width > 0 && thumb.height > 0 && y > 140.0 {
                    let h = 64.0;
                    let w = (h * thumb.width as f64 / thumb.height as f64).min(140.0);
                    p.image(thumb, 58.0, y - h, w, h);
                    if let Some(name) = &n.photo_name {
                        p.text(58.0 + w + 10.0, y - 20.0, 8.0, false, name);
                    }
                    y -= h + 12.0;
                }
            }
            if y < 80.0 { break; }
        }
    }
    if !data.value_snapshots.is_empty() && y > 110.0 {
        y -= 6.0;
        p.text(42.0, y, 11.0, true, "Live value snapshots (read-only)");
        y -= 15.0;
        for v in data.value_snapshots.iter().take(4) {
            p.text(42.0, y, 8.5, false, v);
            y -= 13.0;
        }
    }
    pages.push(p);

    // ---- Page 5: auto timeline + sign-off
    let mut p = Page::new();
    p.text(42.0, 800.0, 16.0, true, "Auto timeline + engineer sign-off");
    p.text(42.0, 782.0, 9.0, false, &format!(
        "Times device-local {} ({}); UTC + offset stored per event in .basnet.",
        meta.timezone,
        offset_label(meta.utc_offset_min)
    ));
    let mut y = 756.0;
    if inc("timeline") {
        for t in data.timeline.iter().take(30) {
            p.text(42.0, y, 8.5, false, t);
            y -= 14.0;
            if y < 300.0 { break; }
        }
        if data.timeline.is_empty() {
            p.text(42.0, y, 10.0, false, "No timeline events recorded.");
            y -= 16.0;
        }
    } else {
        p.text(42.0, y, 10.0, false, "Timeline excluded by engineer toggle.");
        y -= 16.0;
    }
    y = y.min(292.0);
    p.text(42.0, y, 13.0, true, "Engineer sign-off (signature only)");
    y -= 16.0;
    p.rect(42.0, y - 130.0, 330.0, 130.0, None);
    if inc("signoff") {
        match &data.signature {
            Some(sig) => {
                if let Some(img) = &sig.image {
                    if img.width > 0 && img.height > 0 {
                        p.image(img, 52.0, y - 120.0, 310.0, 110.0);
                    }
                }
                for stroke in &sig.strokes {
                    if stroke.len() < 2 { continue; }
                    let mut ops = String::from("0.05 0.09 0.16 RG 2.2 w 1 J ");
                    for (i, pt) in stroke.iter().enumerate() {
                        let x = 52.0 + pt[0].clamp(0.0, 1.0) * 310.0;
                        let yy = y - 10.0 - pt[1].clamp(0.0, 1.0) * 110.0;
                        ops.push_str(&format!("{x:.1} {yy:.1} {} ", if i == 0 { "m" } else { "l" }));
                    }
                    ops.push_str("S\n");
                    p.ops.push_str(&ops);
                }
                p.text(42.0, y - 152.0, 10.0, false, &format!(
                    "Signed: {}  |  {} {} ({})",
                    sig.signer,
                    fmt_utc(sig.signed_utc_ms, sig.utc_offset_min),
                    sig.timezone,
                    offset_label(sig.utc_offset_min)
                ));
            }
            None => {
                p.text(62.0, y - 70.0, 11.0, false, "UNSIGNED - signature missing (export allowed with warning)");
            }
        }
    } else {
        p.text(62.0, y - 70.0, 11.0, false, "Sign-off excluded by engineer toggle.");
    }
    p.text(42.0, y - 176.0, 8.5, false, &format!("Evidence file {}.pdf  |  bundle .pdf/.basnet/.pcapng/.csv same base name", comp.base_name));
    pages.push(p);

    assemble_pdf(pages, comp)
}

fn assemble_pdf(pages: Vec<Page>, comp: &Completeness) -> Vec<u8> {
    // Object layout: 1 catalog, 2 pages, 3/4 fonts, then per page:
    // page obj, content obj, image objs.
    let mut objects: Vec<Vec<u8>> = Vec::new();
    let mut page_ids = Vec::new();
    let mut next_id = 5usize;
    let mut page_objs: Vec<(usize, Vec<u8>)> = Vec::new();
    for (i, page) in pages.iter().enumerate() {
        let page_id = next_id;
        let content_id = next_id + 1;
        next_id += 2;
        let mut image_ids = Vec::new();
        for img in &page.images {
            image_ids.push(next_id);
            next_id += 1;
            let raw = B64.decode(&img.rgb_b64).unwrap_or_default();
            let mut obj = format!(
                "<< /Type /XObject /Subtype /Image /Width {} /Height {} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Length {} >>\nstream\n",
                img.width,
                img.height,
                raw.len()
            )
            .into_bytes();
            obj.extend_from_slice(&raw);
            obj.extend_from_slice(b"\nendstream");
            page_objs.push((image_ids[image_ids.len() - 1], obj));
        }
        let mut content = page.ops.clone();
        // SHA-256 footer on every page (approved design).
        content.push_str(&format!(
            "0.35 g BT /F1 7 Tf 42 30 Td (BAS NetMap evidence SHA-256 {}  |  page {} of {}) Tj ET\n0 g\n",
            comp.sha256,
            i + 1,
            pages.len()
        ));
        let xobjects = if image_ids.is_empty() {
            String::new()
        } else {
            let entries: Vec<String> = image_ids
                .iter()
                .enumerate()
                .map(|(j, id)| format!("/Im{j} {id} 0 R"))
                .collect();
            format!(" /XObject << {} >>", entries.join(" "))
        };
        page_objs.push((
            page_id,
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents {content_id} 0 R /Resources << /Font << /F1 3 0 R /F2 4 0 R >>{xobjects} >> >>"
            )
            .into_bytes(),
        ));
        page_objs.push((
            content_id,
            format!("<< /Length {} >>\nstream\n{}endstream", content.len(), content).into_bytes(),
        ));
        page_ids.push(page_id);
    }
    objects.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
    objects.push(
        format!(
            "<< /Type /Pages /Kids [{}] /Count {} >>",
            page_ids.iter().map(|id| format!("{id} 0 R")).collect::<Vec<_>>().join(" "),
            page_ids.len()
        )
        .into_bytes(),
    );
    objects.push(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_vec());
    objects.push(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>".to_vec());
    page_objs.sort_by_key(|(id, _)| *id);
    for (_, obj) in page_objs {
        objects.push(obj);
    }

    let mut out = b"%PDF-1.4\n".to_vec();
    let mut offsets = Vec::new();
    for (i, obj) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
        out.extend_from_slice(obj);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
    out.extend_from_slice(b"0000000000 65535 f \n");
    for off in &offsets {
        out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    out
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    pub fn sample_session() -> SessionData {
        let mut include = BTreeMap::new();
        for k in ["health", "topology", "inventory", "frames", "checklist", "notes", "timeline", "signoff"] {
            include.insert(k.to_string(), true);
        }
        SessionData {
            meta: SessionMeta {
                name: "TowerA AHU Troubleshooting".into(),
                area: "Level3 PlantRoom".into(),
                engineer: "Gutus".into(),
                number: 3,
                report_type: "BeforeFix".into(),
                simulator: true,
                created_utc_ms: 1_767_000_000_000,
                updated_utc_ms: 1_767_003_600_000,
                timezone: "Asia/Jakarta".into(),
                utc_offset_min: 420,
                health: 72,
            },
            settings: json!({"interface": "Wi-Fi", "serial": "SIMULATOR 9600 8N1 listen-only"}),
            devices: vec![
                DeviceRecord { key: "192.168.1.21".into(), name: "AHU-01 (SIM)".into(), ip: Some("192.168.1.21".into()), mac: Some("00:11:22:33:44:55".into()), vendor: Some("SimVendor".into()), protocol: "BACnet/IP".into(), zone: "ip".into(), health: 96, detail: "BACnet instance 2101".into(), link: "inferred".into(), x: 30.0, y: 25.0 },
                DeviceRecord { key: "rtu-9".into(), name: "Slave 9 (SIM)".into(), ip: None, mac: None, vendor: None, protocol: "Modbus RTU".into(), zone: "serial".into(), health: 0, detail: "silent".into(), link: "problem".into(), x: 70.0, y: 84.0 },
            ],
            frames: vec![SessionFrame {
                id: "f2".into(), ts_utc_ms: 1_767_000_060_000, utc_offset_min: 420,
                source: "simulator".into(), protocol: "Modbus RTU".into(), filter: "modbus".into(),
                summary: "Slave 9 TIMEOUT".into(), error: true, group_key: "rtu-timeout-9".into(),
                decode: "Master -> Slave 9 FC3 timeout".into(), hex: "09 03 00 64 00 02".into(),
                explain: "No response".into(), bookmarked: true,
            }],
            health: json!({"overall": 72, "label": "FAIR", "ip_score": 81, "serial_score": 63,
                "confidence": "high", "deductions": [
                    {"id": "silent-rtu-9", "scope": "serial", "label": "Slave 9 silent", "points": 14, "evidence": "14 timeouts", "evidence_ref": "rtu-9"}]}),
            health_snapshots: vec![json!({"health": 72})],
            advisor: vec![json!({"id": "silent-rtu-9", "priority": "CRITICAL", "title": "Slave 9 silent - restore communication", "gain": 14})],
            advisor_checked: vec![],
            notes: vec![NoteRecord {
                ts_utc_ms: 1_767_000_120_000, utc_offset_min: 420, device: "Slave 9 (SIM)".into(),
                tag: "Fault found".into(), text: "No power LED".into(),
                photo_name: Some("slave9.jpg".into()),
                photo_b64: Some(B64.encode(b"fake-jpeg-bytes")),
                photo_thumb: Some(RawImage { width: 2, height: 1, rgb_b64: B64.encode([255, 0, 0, 0, 255, 0]) }),
            }],
            timeline: vec!["Session started (SIMULATOR)".into(), "Serial capture: Slave 9 timeout".into()],
            value_snapshots: vec!["Supply air temp = 12.8 degC (SIM)".into()],
            include,
            signature: Some(Signature {
                signer: "Gutus".into(), signed_utc_ms: 1_767_003_600_000,
                timezone: "Asia/Jakarta".into(), utc_offset_min: 420,
                strokes: vec![vec![[0.1, 0.7], [0.3, 0.3], [0.5, 0.6], [0.8, 0.4]]],
                image: None,
            }),
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("basnet-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn filename_matches_approved_example() {
        let d = sample_session();
        assert_eq!(
            base_name(&d.meta, "20261225_0538"),
            "20261225_0538_TowerA-AHU-Troubleshooting_Level3-PlantRoom_Gutus_Health72_BeforeFix_Session003"
        );
    }

    #[test]
    fn completeness_warns_unsigned_but_not_blocked() {
        let mut d = sample_session();
        let full = completeness(&d, "20261225_0538");
        assert_eq!(full.percent, 100);
        assert!(full.missing.is_empty());
        d.signature = None;
        let unsigned = completeness(&d, "20261225_0538");
        assert_eq!(unsigned.percent, 95);
        assert_eq!(unsigned.missing, vec!["engineer signature".to_string()]);
        // Signature record with no marks (the v0.2.0 blank-box bug)
        // must count as unsigned, never as signed.
        d.signature = Some(Signature { signer: "Gutus".into(), strokes: vec![vec![]], ..Default::default() });
        assert_eq!(completeness(&d, "20261225_0538").missing, vec!["engineer signature".to_string()]);
        d.include.insert("signoff".into(), false);
        assert_eq!(completeness(&d, "20261225_0538").percent, 100);
    }

    #[test]
    fn hash_stable_and_qr_payload() {
        let d = sample_session();
        let c1 = completeness(&d, "20261225_0538");
        let c2 = completeness(&d, "20261225_0538");
        assert_eq!(c1.sha256, c2.sha256);
        assert_eq!(c1.sha256.len(), 64);
        assert!(c1.qr_payload.contains(&c1.sha256));
        assert!(c1.qr_payload.starts_with("BASNETMAP1|session=003|health=72|"));
        let mut changed = d.clone();
        changed.devices[0].health = 50;
        assert_ne!(evidence_sha256(&changed), c1.sha256);
    }

    #[test]
    fn session_roundtrip_with_photo_and_library() {
        let dir = temp_dir("roundtrip");
        let path = dir.join("session003.basnet");
        let d = sample_session();
        save_session(&path, &d).unwrap();
        // WAL checkpointed: single self-contained file.
        assert!(!dir.join("session003.basnet-wal").exists() || std::fs::metadata(dir.join("session003.basnet-wal")).unwrap().len() == 0);
        let loaded = load_session(&path).unwrap();
        assert_eq!(loaded.meta.name, d.meta.name);
        assert_eq!(loaded.devices.len(), 2);
        assert_eq!(loaded.frames[0].summary, "Slave 9 TIMEOUT");
        assert_eq!(loaded.notes[0].photo_b64, d.notes[0].photo_b64);
        assert_eq!(loaded.signature.as_ref().unwrap().signer, "Gutus");
        assert_eq!(evidence_sha256(&loaded), evidence_sha256(&d));
        let list = list_sessions(&dir);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].health, 72);
        assert_eq!(next_session_number(&dir), 4);
        assert_eq!(health_trend(&dir).len(), 1);
        // Autosave overwrite keeps one file, updated health.
        let mut d2 = d.clone();
        d2.meta.health = 86;
        save_session(&path, &d2).unwrap();
        assert_eq!(load_session(&path).unwrap().meta.health, 86);
    }

    #[test]
    fn compare_detects_new_gone_changed_ip() {
        let old = sample_session();
        let mut new = old.clone();
        new.meta.health = 86;
        new.devices[0].ip = Some("192.168.1.99".into()); // same MAC, IP changed
        new.devices.remove(1); // slave 9 disappeared
        new.devices.push(DeviceRecord {
            key: "192.168.1.50".into(), name: "New Meter".into(), ip: Some("192.168.1.50".into()),
            mac: Some("00:aa:bb:cc:dd:ee".into()), vendor: None, protocol: "Modbus TCP".into(),
            zone: "ip".into(), health: 90, detail: String::new(), link: "inferred".into(), x: 50.0, y: 25.0,
        });
        let r = compare_sessions(&old, &new);
        assert_eq!(r.new_devices.len(), 1);
        assert_eq!(r.disappeared.len(), 1);
        assert_eq!(r.ip_changed.len(), 1);
        assert!(r.ip_changed[0].contains("192.168.1.21"));
        assert_eq!(r.health_delta, 14);
    }

    #[test]
    fn pdf_five_pages_footer_hash_and_text() {
        let d = sample_session();
        let comp = completeness(&d, "20261225_0538");
        let pdf = build_pdf(&d, &comp, "25 Dec 2026 05:38 Asia/Jakarta");
        let text = String::from_utf8_lossy(&pdf);
        assert!(text.starts_with("%PDF-1.4"));
        assert_eq!(text.matches("/Type /Page ").count(), 5);
        assert_eq!(text.matches(&format!("evidence SHA-256 {}", comp.sha256)).count(), 5); // footer every page
        assert!(text.contains("Evidence Report"));
        assert!(text.contains("SIMULATOR"));
        assert!(text.contains("Slave 9"));
        assert!(text.contains("Signed: Gutus"));
        // Signature stroke actually rendered: dark stroke ops with
        // move/line inside sign-off box (sample stroke starts 0.1,0.7).
        assert!(text.contains("0.05 0.09 0.16 RG 2.2 w"), "signature stroke ops missing");
        assert!(text.contains("83.0"), "signature start x missing");
        assert!(text.contains("Asia/Jakarta"));
    }

    #[test]
    fn bundle_same_basename_zip_and_csv() {
        let dir = temp_dir("bundle");
        let req = ExportRequest {
            data: sample_session(),
            local_stamp: "20261225_0538".into(),
            local_year: "2026".into(),
            local_month: "12".into(),
            local_time_label: "25 Dec 2026 05:38 Asia/Jakarta".into(),
        };
        let r = export_bundle(&req, &dir).unwrap();
        assert!(r.directory.replace('\\', "/").ends_with("2026/12/Level3-PlantRoom"), "{}", r.directory);
        for p in [&r.pdf, &r.basnet, &r.pcapng, &r.csv, &r.zip] {
            assert!(Path::new(p).is_file(), "missing {p}");
            assert!(p.contains(&r.base_name));
        }
        let csv = std::fs::read_to_string(&r.csv).unwrap();
        assert!(csv.starts_with("name,ip,mac"));
        assert!(csv.contains("AHU-01"));
        let loaded = load_session(Path::new(&r.basnet)).unwrap();
        assert_eq!(evidence_sha256(&loaded), r.sha256);
        let zip_bytes = std::fs::read(&r.zip).unwrap();
        let mut archive = zip::ZipArchive::new(std::io::Cursor::new(zip_bytes)).unwrap();
        assert_eq!(archive.len(), 4);
        let names: Vec<String> = (0..archive.len())
            .map(|i| archive.by_index(i).unwrap().name().unwrap().into_owned())
            .collect();
        assert!(names.iter().all(|n| n.starts_with(&r.base_name)));
        assert_eq!(r.completeness, 100);
        assert!(r.warnings.iter().any(|w| w.contains("SIMULATOR")));
    }
}
