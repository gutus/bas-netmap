//! Backend modules. Slice 2 implements IP network discovery; later slices
//! remain documented stubs so the approved design has a home in code
//! without pretending the function exists yet.

/// Slice 2: laptop interface enumeration (Ethernet/Wi-Fi/tether/VPN/
/// virtual/loopback) + Wi-Fi detail best effort.
pub mod interfaces;

/// Slice 2: subnet/range math, OUI vendor, ARP parse, ping, mDNS reverse.
pub mod netutil;

/// Slice 2: BACnet/IP Who-Is/I-Am + ReadProperty identity (read-only).
pub mod bacnet;

/// Slice 2: Modbus TCP MEI identification + safe register read (read-only).
pub mod modbus;

/// Slice 2: IP network discovery engine + IP health from scan evidence.
pub mod discovery;

/// Slice 2: Safe Apply + Auto-Restore platform layer per OS.
pub mod safe_apply;

/// Slice 2: loopback virtual BACnet/IP + Modbus TCP simulator responders.
pub mod simulator;

/// Slice 3: serial port enumeration, listen-only capture, active-read
/// polling (read-only), RTU/MS-TP/raw decoders, virtual serial bus
/// simulator, serial health/advisor, pcapng writer.
pub mod serial;

/// Slice 4: communication health index, subscores, confidence,
/// deduction waterfall, parameters, per-device health.
pub mod health;

/// Slice 4: troubleshooter advisor rules, targeted retest, watch alerts.
pub mod advisor;

/// Slice 4: IP tools (subnet/duplicate/free-IP/rogue DHCP) + SNMP/LLDP.
pub mod tools;

/// Slice 4: read live values (BACnet present-value, Modbus scaling).
pub mod values;

/// Slice 5: .basnet session store (SQLite + attachments), autosave,
/// offline reopen, compare/trend. Timestamps stored UTC + capture offset.
pub mod session {
    pub const SLICE: u8 = 5;
}

/// Slice 5: PDF evidence, auto filename, signature, bundle
/// (.pdf/.basnet/.pcapng/.csv), SHA-256 + QR verification.
pub mod export {
    pub const SLICE: u8 = 5;
}

/// Optional passive IP network capture: detect Npcap (Windows) / libpcap
/// (macOS/Linux) and guide install. Never bundle free Npcap without the
/// required OEM/redistribution license.
pub mod capture_driver {
    pub const OPTIONAL: bool = true;
}
