// Simulator/sample data for Slice 1. This is illustrative only and must
// never be presented as a real site. Real discovery arrives in Slice 2+.

export type FaultKey = "silentSlave" | "crc" | "vfdException" | "unknown";

export interface FaultDef {
  key: FaultKey;
  label: string;
  deduction: number;
  scope: "ethernet" | "serial";
}

export const FAULTS: FaultDef[] = [
  { key: "silentSlave", label: "Slave 9 silent", deduction: 14, scope: "serial" },
  { key: "crc", label: "Chiller CRC errors", deduction: 8, scope: "serial" },
  { key: "vfdException", label: "VFD exception 02", deduction: 4, scope: "ethernet" },
  { key: "unknown", label: "Unknown device .77", deduction: 2, scope: "ethernet" },
];

export interface Device {
  id: string;
  name: string;
  sub: string;
  health: number;
  x: number; // percent in map
  y: number;
  zone: "ethernet" | "serial";
  protocols: string[];
  ip?: string;
  detail: string;
  web?: { label: string; url: string }[];
  pingBase?: number;
  pingSpread?: number;
  pingLoss?: number;
  fault?: FaultKey;
}

export const DEVICES: Device[] = [
  { id: "switch", name: "BAS Switch", sub: "192.168.1.2", health: 98, x: 50, y: 29, zone: "ethernet", protocols: ["ethernet"], ip: "192.168.1.2", detail: "IP 192.168.1.2 · MAC/vendor discovered (simulator) · SNMP/LLDP capable · confirmed links", web: [{ label: "HTTPS · port 443", url: "https://192.168.1.2/" }], pingBase: 2, pingSpread: 2, pingLoss: 0 },
  { id: "ahu", name: "AHU-01", sub: "192.168.1.21 · BACnet #2101", health: 96, x: 17, y: 29, zone: "ethernet", protocols: ["ethernet", "bacnet"], ip: "192.168.1.21", detail: "IP 192.168.1.21 · MAC/vendor discovered (simulator) · BACnet instance 2101 · object name/model/firmware · supply temp 12.8 °C", web: [{ label: "HTTPS · port 443", url: "https://192.168.1.21/" }, { label: "HTTP · port 80", url: "http://192.168.1.21/" }], pingBase: 14, pingSpread: 7, pingLoss: 0 },
  { id: "supervisor", name: "Supervisor", sub: "BACnet #1001", health: 91, x: 83, y: 29, zone: "ethernet", protocols: ["ethernet", "bacnet"], ip: "192.168.1.10", detail: "BACnet instance 1001 · object name/model/firmware discovered (simulator)", web: [{ label: "HTTPS · port 443", url: "https://192.168.1.10/" }], pingBase: 9, pingSpread: 5, pingLoss: 0 },
  { id: "vfd", name: "VFD Pump-01", sub: "Modbus TCP · exception 02", health: 71, x: 50, y: 52, zone: "ethernet", protocols: ["ethernet", "modbus"], ip: "192.168.1.31", detail: "Modbus TCP · exception 02 on register 40101 (simulator) · live values read-only", web: [{ label: "HTTP · port 80", url: "http://192.168.1.31/" }], pingBase: 38, pingSpread: 55, pingLoss: 0.12, fault: "vfdException" },
  { id: "unknown", name: "Unknown .77", sub: "192.168.1.77", health: 25, x: 83, y: 52, zone: "ethernet", protocols: ["ethernet"], ip: "192.168.1.77", detail: "IP 192.168.1.77 · identity unknown · no HTTP/HTTPS service detected · check switch port / IP conflict", web: [], pingBase: 80, pingSpread: 90, pingLoss: 0.35, fault: "unknown" },
  { id: "meter", name: "Energy Meter S1", sub: "Modbus RTU", health: 94, x: 13, y: 84, zone: "serial", protocols: ["serial", "modbus"], detail: "Slave 1 · 230.4 V · 12.6 A (simulator) · serial-only, no IP/web server" },
  { id: "vfd2", name: "VFD Slave 2", sub: "Modbus RTU", health: 88, x: 37, y: 84, zone: "serial", protocols: ["serial", "modbus"], detail: "Slave 2 · responding (simulator) · serial-only, no IP/web server" },
  { id: "chiller", name: "Chiller Slave 5", sub: "CRC errors", health: 58, x: 62, y: 84, zone: "serial", protocols: ["serial", "modbus"], detail: "Slave 5 · CRC errors ×3 (simulator) · check termination/shielding · serial-only", fault: "crc" },
  { id: "slave9", name: "Slave 9", sub: "SILENT", health: 0, x: 87, y: 84, zone: "serial", protocols: ["serial", "modbus"], detail: "Slave 9 · timeout ×14 (simulator) · power/ID/baud/A-B checks · serial-only", fault: "silentSlave" },
];

export interface Frame {
  id: string;
  time: string;
  proto: string;
  filter: "bacnet" | "modbus" | "mstp" | "unknown";
  info: string;
  error: boolean;
  grouped?: string;
  decode: string;
  hex: string;
  explain: string;
  fault?: FaultKey;
}

export const FRAMES: Frame[] = [
  { id: "f1", time: "06:28:11", proto: "Modbus RTU", filter: "modbus", info: "Meter S1 response · 230.4 V · 12.6 A", error: false, decode: "Slave 1 · FC03 Read Holding Registers · 40101=2304 (×0.1 V) · 40102=126 (×0.1 A) · CRC OK", hex: "01 03 04 09 00 00 7E .. ..", explain: "What happened: meter answered a read. What it means: bus and slave healthy. What to check: nothing." },
  { id: "f2", time: "06:28:12", proto: "Modbus RTU", filter: "modbus", info: "Slave 9 timeout ×14", error: true, grouped: "first 06:11 · last 06:28", decode: "Slave 9 · FC03 request sent · no response within timeout · grouped ×14", hex: "09 03 00 64 00 02 .. ..", explain: "What happened: requests to Slave 9 get no reply. What it means: device off, wrong ID/baud, or A/B swapped. What to check: power → slave ID → baud/parity → A/B polarity → test alone.", fault: "silentSlave" },
  { id: "f3", time: "06:28:13", proto: "Modbus RTU", filter: "modbus", info: "Chiller S5 CRC error ×3", error: true, grouped: "first 06:20 · last 06:28", decode: "Slave 5 · FC03 response · CRC mismatch · frame discarded", hex: "05 03 04 .. .. .. .. (CRC bad)", explain: "What happened: reply arrived corrupted. What it means: termination, stubs, shielding, or noise from VFD power cables. What to check: 120Ω both ends, short stubs, shield grounded one end, cable separation.", fault: "crc" },
  { id: "f4", time: "06:28:14", proto: "BACnet/IP", filter: "bacnet", info: "I-Am AHU-01 · instance 2101 · supply temp 12.8 °C", error: false, decode: "BACnet I-Am · device instance 2101 · max APDU 1476 · segmentation supported", hex: "81 0B 00 19 01 20 FF FF 00 FF 10 08 ..", explain: "What happened: AHU-01 announced itself. What it means: BACnet/IP discovery working. What to check: nothing." },
  { id: "f5", time: "06:28:15", proto: "Unknown / ARP", filter: "unknown", info: "192.168.1.77 identity unknown", error: true, decode: "ARP reply · 192.168.1.77 · vendor unknown · no BACnet/Modbus/web response", hex: "FF FF FF FF FF FF .. 08 06 ..", explain: "What happened: an unidentified device is on the BAS network. What it means: possible rogue/unknown equipment or IP conflict. What to check: switch-port trace, IP conflict, disconnect test in a safe window.", fault: "unknown" },
  { id: "f6", time: "06:28:16", proto: "BACnet MS/TP", filter: "mstp", info: "Token pass · MAC 12 → MAC 13", error: false, decode: "MS/TP token frame · destination MAC 13 · source MAC 12 · header CRC OK", hex: "55 FF 00 0D 0C 00 00 ..", explain: "What happened: MS/TP token rotating normally. What it means: trunk healthy. What to check: token rotation time if load rises." },
];

export interface AdvisorItem {
  id: string;
  priority: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  text: string;
  gain: number;
  frameId?: string;
  fault?: FaultKey;
}

export const ADVISOR: AdvisorItem[] = [
  { id: "a1", priority: "CRITICAL", text: "Slave 9 not responding — power → slave ID → baud/parity → A/B polarity → test alone.", gain: 14, frameId: "f2", fault: "silentSlave" },
  { id: "a2", priority: "CRITICAL", text: "CRC errors Chiller S5 — 120Ω termination both ends, short stubs, shield one end, separate from VFD power.", gain: 8, frameId: "f3", fault: "crc" },
  { id: "a3", priority: "HIGH", text: "VFD exception 02 — verify register map/offset/writable flag.", gain: 4, fault: "vfdException" },
  { id: "a4", priority: "HIGH", text: "Identify unknown .77 — switch-port trace, IP conflict check, disconnect test in safe window.", gain: 2, frameId: "f5", fault: "unknown" },
  { id: "a5", priority: "MEDIUM", text: "Reduce RS-485 load 38% — poll interval / fewer registers / split bus.", gain: 3 },
  { id: "a6", priority: "LOW", text: "Watch AHU jitter — switch errors, cable quality, re-measure.", gain: 1 },
];
