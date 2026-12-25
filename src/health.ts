// Slice 4 health/advisor/watch/values/tools types mirroring Rust backend.

import type { ScanResult } from "./discovery";
import type { CaptureStats, FrameRecord } from "./serial";

export interface Deduction {
  id: string;
  scope: string;
  label: string;
  points: number;
  evidence: string;
  evidence_ref: string;
}

export interface HealthReport {
  overall: number;
  label: string;
  ip_score: number | null;
  serial_score: number | null;
  confidence: string;
  confidence_percent: number;
  deductions: Deduction[];
  parameters: {
    avg_latency_ms: number | null;
    p95_latency_ms: number | null;
    jitter_ms: number | null;
    loss_percent: number | null;
    crc_errors: number;
    framing_errors: number;
    timeouts: number;
    exceptions: number;
    bus_load_percent: number;
    availability_percent: number | null;
    wifi_signal_dbm: number | null;
    token_rotation_ms: number | null;
  };
  devices_worst_first: { key: string; name: string; scope: string; health: number; detail: string }[];
  disclaimer: string;
}

export interface AdvisorItem4 {
  id: string;
  priority: string;
  title: string;
  checks: string[];
  evidence: string;
  evidence_ref: string;
  evidence_kind: string;
  gain: number;
  retest_kind: string;
  retest_target: string;
}

export interface Analysis {
  health: HealthReport;
  advisor: AdvisorItem4[];
  estimated_gain: number;
}

export interface LiveValue {
  label: string;
  value: string;
  numeric: number | null;
  unit: string;
  status: string;
  raw: string;
  simulator: boolean;
}

export interface SubnetInfo {
  cidr: string;
  network: string;
  broadcast: string;
  netmask: string;
  wildcard: string;
  first_host: string;
  last_host: string;
  host_count: number;
  is_private: boolean;
  contains: boolean | null;
}

export interface DhcpResult {
  offers: { server_ip: string; offered_ip: string; router: string | null; dns: string[]; lease_s: number | null }[];
  rogue_suspected: boolean;
  note: string;
  simulator: boolean;
}

export interface SnmpResult {
  ip: string;
  sys_name: string | null;
  sys_descr: string | null;
  interfaces: string[];
  lldp_neighbors: string[];
  confirmed_links: string[];
  note: string;
  simulator: boolean;
}

export interface EvidenceInput {
  interface_kind: string;
  wifi_signal_dbm: number | null;
  laptop_ip: string | null;
  gateway: string | null;
  scan_range: string;
  duration_s: number;
  ip_devices: unknown[];
  serial_devices: unknown[];
  frames: {
    total: number;
    errors: number;
    crc_errors: number;
    framing_errors: number;
    timeouts: number;
    exceptions: number;
    token_frames: number;
    token_rotation_ms: number | null;
    bus_load_percent: number;
  };
  resolved_ids: string[];
  simulator: boolean;
}

/** Build health-engine evidence from scan + capture + frames. */
export function buildEvidence(opts: {
  scan: ScanResult | null;
  serial: CaptureStats | null;
  frames: FrameRecord[];
  interfaceKind: string;
  wifiSignal: number | null;
  laptopIp: string | null;
  gateway: string | null;
  scanRange: string;
  pingSamples: (number | null)[];
  pingDeviceIp: string | null;
  resolvedIds: string[];
  simulator: boolean;
  sampleFaults: { silentSlave: boolean; crc: boolean; vfdException: boolean; unknown: boolean } | null;
}): EvidenceInput {
  const { scan, serial, frames } = opts;
  const ipDevices = scan
    ? scan.devices.map((d) => ({
        ip: d.ip,
        name: d.name,
        mac: d.mac,
        protocols: d.protocols,
        ping_ms: d.ping_ms,
        ping_samples: opts.pingDeviceIp === d.ip ? opts.pingSamples : [],
        open_ports: d.open_ports,
        flags: d.flags,
        bacnet_instance: d.bacnet?.instance ?? null,
        modbus_exception: d.modbus?.exception ?? null,
        health: d.health,
      }))
    : opts.sampleFaults
      ? [
          { ip: "192.168.1.21", name: "AHU-01 (SIM)", mac: null, protocols: ["ip", "bacnet"], ping_ms: 14, ping_samples: [], open_ports: [443], flags: [], bacnet_instance: 2101, modbus_exception: null, health: 96 },
          ...(opts.sampleFaults.vfdException
            ? [{ ip: "192.168.1.31", name: "VFD Pump-01 (SIM)", mac: null, protocols: ["ip", "modbus"], ping_ms: 38, ping_samples: [], open_ports: [80, 502], flags: [], bacnet_instance: null, modbus_exception: "Modbus exception 02 — Illegal Data Address", health: 71 }]
            : []),
          ...(opts.sampleFaults.unknown
            ? [{ ip: "192.168.1.77", name: "Unknown .77 (SIM)", mac: null, protocols: ["ip"], ping_ms: 80, ping_samples: [], open_ports: [], flags: ["unknown"], bacnet_instance: null, modbus_exception: null, health: 25 }]
            : []),
        ]
      : [];
  const serialDevices = serial
    ? serial.devices.map((d) => ({
        key: d.key,
        name: d.name,
        protocol: d.protocol,
        health: d.health,
        frames: d.frames,
        errors: d.errors,
        silent: d.silent,
      }))
    : opts.sampleFaults
      ? [
          { key: "rtu-1", name: "Energy Meter S1 (SIM)", protocol: "Modbus RTU", health: 94, frames: 120, errors: 0, silent: false },
          ...(opts.sampleFaults.silentSlave
            ? [{ key: "rtu-9", name: "Slave 9 (SIM)", protocol: "Modbus RTU", health: 0, frames: 14, errors: 14, silent: true }]
            : []),
        ]
      : [];
  const tokenFrames = frames.filter((f) => f.group_key.startsWith("mstp-token") || f.summary.toLowerCase().includes("token"));
  let tokenRotation: number | null = null;
  if (tokenFrames.length > 1) {
    const times = tokenFrames.map((f) => f.ts_utc_ms).sort((a, b) => a - b);
    tokenRotation = (times[times.length - 1] - times[0]) / (times.length - 1);
  }
  const frameEvidence = serial || frames.length
    ? {
        total: frames.length,
        errors: frames.filter((f) => f.error).length,
        crc_errors: frames.filter((f) => f.group_key.includes("crc")).length,
        framing_errors: frames.filter((f) => f.group_key.includes("framing")).length,
        timeouts: frames.filter((f) => f.group_key.includes("timeout")).length,
        exceptions: frames.filter((f) => f.group_key.includes("-exc-")).length,
        token_frames: tokenFrames.length,
        token_rotation_ms: tokenRotation,
        bus_load_percent: serial?.bus_load_percent ?? 0,
      }
    : opts.sampleFaults
      ? {
          total: 1284,
          errors: 17,
          crc_errors: opts.sampleFaults.crc ? 3 : 0,
          framing_errors: 0,
          timeouts: opts.sampleFaults.silentSlave ? 14 : 0,
          exceptions: 0,
          token_frames: 0,
          token_rotation_ms: null,
          bus_load_percent: 38,
        }
      : { total: 0, errors: 0, crc_errors: 0, framing_errors: 0, timeouts: 0, exceptions: 0, token_frames: 0, token_rotation_ms: null, bus_load_percent: 0 };
  return {
    interface_kind: opts.interfaceKind,
    wifi_signal_dbm: opts.wifiSignal,
    laptop_ip: opts.laptopIp,
    gateway: opts.gateway,
    scan_range: opts.scanRange,
    duration_s: serial?.duration_s ?? (scan ? scan.duration_ms / 1000 : opts.sampleFaults ? 600 : 0),
    ip_devices: ipDevices,
    serial_devices: serialDevices,
    frames: frameEvidence,
    resolved_ids: opts.resolvedIds,
    simulator: opts.simulator,
  };
}
