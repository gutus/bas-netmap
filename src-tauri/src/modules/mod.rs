//! Backend modules for the professional troubleshooter. Test-only
//! responders are compiled only under cfg(test).

/// laptop interface enumeration (Ethernet/Wi-Fi/tether/VPN/
/// virtual/loopback) + Wi-Fi detail best effort.
pub mod interfaces;

/// subnet/range math, OUI vendor, ARP parse, ping, mDNS reverse.
pub mod netutil;

/// BACnet/IP Who-Is/I-Am + ReadProperty identity (read-only).
pub mod bacnet;

/// Modbus TCP MEI identification + safe register read (read-only).
pub mod modbus;

/// IP network discovery engine + IP health from scan evidence.
pub mod discovery;

/// Safe Apply + Auto-Restore platform layer per OS.
pub mod safe_apply;

/// loopback virtual BACnet/IP + Modbus TCP simulator responders.
#[cfg(test)]
pub mod simulator;
pub mod topology;
pub mod oui_data;

/// serial port enumeration, listen-only capture, active-read
/// polling (read-only), RTU/MS-TP/raw decoders, virtual serial bus
/// simulator, serial health/advisor, pcapng writer.
pub mod serial;

/// communication health index, subscores, confidence,
/// deduction waterfall, parameters, per-device health.
pub mod health;

/// troubleshooter advisor rules, targeted retest, watch alerts.
pub mod advisor;

/// IP tools (subnet/duplicate/free-IP/rogue DHCP) + SNMP/LLDP.
pub mod tools;

/// read live values (BACnet present-value, Modbus scaling).
pub mod values;

/// .basnet session store (SQLite WAL autosave, offline reopen,
/// compare/trend) + PDF evidence (5 pages, SHA-256 + QR, signature-only
/// sign-off) + same-basename bundle/zip. UTC + offset stored.
pub mod evidence;

/// optional passive-capture driver detection (Npcap Windows /
/// libpcap macOS+Linux, detect + guide install, never bundle free
/// Npcap) + .pcap/.pcapng import decode into the frame timeline.
pub mod capture_driver;
