// Slice 2 discovery types mirroring the Rust backend (serde JSON).

export interface WifiInfo {
  ssid: string | null;
  band: string | null;
  channel: number | null;
  signal_dbm: number | null;
  signal_percent: number | null;
  unavailable_reason: string | null;
}

export interface NetInterface {
  name: string;
  kind: string;
  kind_label: string;
  icon: string;
  ipv4: string | null;
  netmask: string | null;
  cidr: string | null;
  broadcast: string | null;
  mac: string | null;
  gateway: string | null;
  is_loopback: boolean;
  wifi: WifiInfo | null;
  warning: string | null;
}

export interface BacnetDevice {
  ip: string;
  instance: number;
  max_apdu: number;
  segmentation: string;
  vendor_id: number;
  object_name: string | null;
  model_name: string | null;
  firmware_revision: string | null;
  vendor_name: string | null;
}

export interface ModbusDevice {
  ip: string;
  unit_id: number;
  vendor_name: string | null;
  product_code: string | null;
  revision: string | null;
  vendor_url: string | null;
  product_name: string | null;
  model_name: string | null;
  user_application_name: string | null;
  sample_registers: number[];
  exception: string | null;
}

export interface DiscoveredDevice {
  ip: string;
  name: string;
  hostname: string | null;
  mac: string | null;
  vendor: string | null;
  protocols: string[];
  ping_ms: number | null;
  open_ports: number[];
  web_url: string | null;
  web_title: string | null;
  bacnet: BacnetDevice | null;
  modbus: ModbusDevice | null;
  flags: string[];
  health: number;
  link_evidence: string;
}

export interface ScanResult {
  simulator: boolean;
  interface_name: string;
  scan_range: string;
  scanned_hosts: number;
  alive_hosts: number;
  duration_ms: number;
  devices: DiscoveredDevice[];
  ip_score: number;
  deductions: { label: string; points: number; evidence: string }[];
  advisor: { priority: string; text: string; gain: number }[];
  warnings: string[];
  timeline: string[];
  avg_latency_ms: number | null;
  confidence: string;
}

export interface SimulatorInfo {
  running: boolean;
  label: string;
  bacnet_port: number | null;
  modbus_port: number | null;
  bacnet_instance: number;
  snmp_port: number | null;
  scan_range: string;
}

export interface SafeApplyPlan {
  os: string;
  dry_run: boolean;
  admin_required: boolean;
  admin_message: string;
  conflict_checked_ip: string | null;
  conflict_found: boolean;
  conflict_detail: string;
  apply_steps: { label: string; display: string }[];
  restore_steps: { label: string; display: string }[];
  post_apply_tests: string[];
  timeline: string[];
}

export function interfaceLabel(i: NetInterface): string {
  const wifi =
    i.kind === "wifi" && i.wifi
      ? i.wifi.ssid
        ? ` · SSID “${i.wifi.ssid}”${i.wifi.band ? ` · ${i.wifi.band}` : ""}${i.wifi.signal_dbm != null ? ` · ${i.wifi.signal_dbm} dBm` : ""}${i.wifi.channel ? ` · ch ${i.wifi.channel}` : ""}`
        : " · Wi-Fi detail unavailable"
      : "";
  return `${i.icon} ${i.name} — ${i.kind_label}${i.ipv4 ? ` · ${i.ipv4}` : " · no IPv4"}${wifi}`;
}

export function deviceDetail(d: DiscoveredDevice): string {
  const parts: string[] = [`IP ${d.ip}`];
  if (d.hostname) parts.push(`hostname ${d.hostname}`);
  if (d.mac) parts.push(`MAC ${d.mac}${d.vendor ? ` (${d.vendor})` : ""}`);
  if (d.ping_ms != null) parts.push(`ping ${d.ping_ms.toFixed(1)} ms`);
  if (d.open_ports.length) parts.push(`open TCP ${d.open_ports.join("/")}`);
  if (d.web_title) parts.push(`web “${d.web_title}”`);
  if (d.bacnet) {
    const b = d.bacnet;
    parts.push(
      `BACnet instance ${b.instance}${b.object_name ? ` · ${b.object_name}` : ""}${b.model_name ? ` · model ${b.model_name}` : ""}${b.firmware_revision ? ` · fw ${b.firmware_revision}` : ""}${b.vendor_name ? ` · ${b.vendor_name}` : ` · vendor id ${b.vendor_id}`} · max APDU ${b.max_apdu} · ${b.segmentation}`,
    );
  }
  if (d.modbus) {
    const m = d.modbus;
    parts.push(
      `Modbus TCP unit ${m.unit_id}${m.vendor_name ? ` · ${m.vendor_name}` : ""}${m.product_code ? ` · ${m.product_code}` : ""}${m.revision ? ` · rev ${m.revision}` : ""}${m.sample_registers.length ? ` · 40001..=${m.sample_registers.join(",")}` : ""}${m.exception ? ` · ${m.exception}` : ""}`,
    );
  }
  if (d.flags.length) parts.push(`flags: ${d.flags.join(", ")}`);
  parts.push(`link ${d.link_evidence}`);
  return parts.join(" · ");
}
