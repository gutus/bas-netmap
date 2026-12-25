// Health/advisor/watch/values/tools types mirroring Rust backend.

import type { ScanResult } from "./discovery";
import type { CaptureStats, FrameRecord } from "./serial";

export interface Deduction { id: string; scope: string; label: string; points: number; evidence: string; evidence_ref: string; }
export interface HealthReport {
  overall: number; label: string; ip_score: number | null; serial_score: number | null;
  confidence: string; confidence_percent: number; deductions: Deduction[];
  parameters: { avg_latency_ms: number | null; p95_latency_ms: number | null; jitter_ms: number | null; loss_percent: number | null; crc_errors: number; framing_errors: number; timeouts: number; exceptions: number; bus_load_percent: number; availability_percent: number | null; wifi_signal_dbm: number | null; token_rotation_ms: number | null; };
  devices_worst_first: { key: string; name: string; scope: string; health: number; detail: string }[];
  disclaimer: string;
}
export interface AdvisorItem4 {
  id: string; priority: string; title: string; causes: string[]; checks: string[];
  evidence: string; evidence_ref: string; evidence_kind: string; gain: number;
  retest_kind: string; retest_target: string;
}
export interface Analysis { health: HealthReport; advisor: AdvisorItem4[]; estimated_gain: number; }
export interface LiveValue { label: string; value: string; numeric: number | null; unit: string; status: string; raw: string; }
export interface SubnetInfo { cidr: string; network: string; broadcast: string; netmask: string; wildcard: string; first_host: string; last_host: string; host_count: number; is_private: boolean; contains: boolean | null; }
export interface DhcpResult { offers: { server_ip: string; offered_ip: string; router: string | null; dns: string[]; lease_s: number | null }[]; rogue_suspected: boolean; note: string; }
export interface SnmpResult { ip: string; sys_name: string | null; sys_descr: string | null; interfaces: string[]; lldp_neighbors: string[]; confirmed_links: string[]; note: string; }
export interface TopologyDetection { kind: string; confidence: string; why: string; supported: string[]; center: string | null; }
export interface GatewayDnsResult { gateway: string | null; gateway_ms: number | null; gateway_ok: boolean | null; dns_name: string; dns_resolved: string[]; dns_ok: boolean; verdict: string; }

export interface EvidenceInput {
  interface_kind: string; wifi_signal_dbm: number | null; laptop_ip: string | null;
  gateway: string | null; scan_range: string; duration_s: number;
  ip_devices: unknown[]; serial_devices: unknown[];
  frames: { total: number; errors: number; crc_errors: number; framing_errors: number; timeouts: number; exceptions: number; token_frames: number; token_rotation_ms: number | null; bus_load_percent: number; };
  resolved_ids: string[]; expected_protocols: string[];
  dhcp_servers: string[]; gateway_ok: boolean | null; dns_ok: boolean | null;
}

/** Health evidence strictly from real scan/capture/tool results. */
export function buildEvidence(opts: {
  scan: ScanResult | null; serial: CaptureStats | null; frames: FrameRecord[];
  interfaceKind: string; wifiSignal: number | null; laptopIp: string | null;
  gateway: string | null; scanRange: string; pingSamples: (number | null)[];
  pingDeviceIp: string | null; resolvedIds: string[]; expectedProtocols: string[];
  dhcpServers: string[]; gatewayOk: boolean | null; dnsOk: boolean | null;
}): EvidenceInput {
  const { scan, serial, frames } = opts;
  const ipDevices = scan ? scan.devices.map((d) => ({
    ip: d.ip, name: d.name, mac: d.mac, protocols: d.protocols, ping_ms: d.ping_ms,
    ping_samples: opts.pingDeviceIp === d.ip ? opts.pingSamples : [],
    open_ports: d.open_ports, flags: d.flags,
    bacnet_instance: d.bacnet?.instance ?? null,
    modbus_exception: d.modbus?.exception ?? null, health: d.health,
  })) : [];
  const serialDevices = serial ? serial.devices.map((d) => ({
    key: d.key, name: d.name, protocol: d.protocol, health: d.health,
    frames: d.frames, errors: d.errors, silent: d.silent,
  })) : [];
  const tokenFrames = frames.filter((f) => f.group_key.startsWith("mstp-token") || f.summary.toLowerCase().includes("token"));
  let tokenRotation: number | null = null;
  if (tokenFrames.length > 1) {
    const times = tokenFrames.map((f) => f.ts_utc_ms).sort((a, b) => a - b);
    tokenRotation = (times[times.length - 1] - times[0]) / (times.length - 1);
  }
  const serialFrames = frames.filter((f) => f.source !== "ip");
  return {
    interface_kind: opts.interfaceKind, wifi_signal_dbm: opts.wifiSignal,
    laptop_ip: opts.laptopIp, gateway: opts.gateway, scan_range: opts.scanRange,
    duration_s: serial?.duration_s ?? (scan ? scan.duration_ms / 1000 : 0),
    ip_devices: ipDevices, serial_devices: serialDevices,
    frames: {
      total: frames.length, errors: frames.filter((f) => f.error).length,
      crc_errors: serialFrames.filter((f) => f.group_key.includes("crc")).length,
      framing_errors: serialFrames.filter((f) => f.group_key.includes("framing")).length,
      timeouts: serialFrames.filter((f) => f.group_key.includes("timeout")).length,
      exceptions: serialFrames.filter((f) => f.group_key.includes("-exc-")).length,
      token_frames: tokenFrames.length, token_rotation_ms: tokenRotation,
      bus_load_percent: serial?.bus_load_percent ?? 0,
    },
    resolved_ids: opts.resolvedIds, expected_protocols: opts.expectedProtocols,
    dhcp_servers: opts.dhcpServers, gateway_ok: opts.gatewayOk, dns_ok: opts.dnsOk,
  };
}
