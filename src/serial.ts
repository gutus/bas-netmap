// Serial types mirroring the Rust backend (serde JSON).

import type { ScanResult } from "./discovery";

export interface SerialPortInfo {
  name: string;
  kind: string;
  vid: string | null;
  pid: string | null;
  manufacturer: string | null;
  product: string | null;
  serial_number: string | null;
  adapter_guess: string;
  label: string;
}

export interface FrameRecord {
  id: string;
  ts_utc_ms: number;
  utc_offset_min: number;
  source: string;
  protocol: string;
  filter: string;
  summary: string;
  error: boolean;
  group_key: string;
  decode: string;
  hex: string;
  explain: string;
}

export interface CaptureStats {
  running: boolean;
  label: string;
  frames: number;
  errors: number;
  bus_load_percent: number;
  score: number;
  deductions: { label: string; points: number; evidence: string }[];
  advisor: { priority: string; text: string; gain: number }[];
  devices: {
    key: string;
    name: string;
    protocol: string;
    health: number;
    frames: number;
    errors: number;
    silent: boolean;
    detail: string;
  }[];
  duration_s: number;
}

export interface DisplayFrame extends FrameRecord {
  count: number;
  first_ms: number;
  last_ms: number;
}

export const frameTime = (ms: number) =>
  new Date(ms).toLocaleTimeString(undefined, { hour12: false });

/** Group repeated frames (errors especially) by group_key: one row with
 * count + first/last time, latest frame as the representative. */
export function groupFrames(frames: FrameRecord[]): DisplayFrame[] {
  const byKey = new Map<string, DisplayFrame>();
  const order: string[] = [];
  for (const f of frames) {
    const existing = byKey.get(f.group_key);
    if (!existing) {
      byKey.set(f.group_key, { ...f, count: 1, first_ms: f.ts_utc_ms, last_ms: f.ts_utc_ms });
      order.push(f.group_key);
    } else {
      existing.count += 1;
      existing.last_ms = f.ts_utc_ms;
      // keep latest representative content
      existing.id = f.id;
      existing.ts_utc_ms = f.ts_utc_ms;
      existing.summary = f.summary;
      existing.decode = f.decode;
      existing.hex = f.hex;
      existing.explain = f.explain;
    }
  }
  return order
    .map((k) => byKey.get(k)!)
    .sort((a, b) => b.last_ms - a.last_ms);
}

/** Discovery evidence as IP frames in the combined timeline (scan
 * results: BACnet I-Am, Modbus TCP identity, unknown/ARP flags). */
export function ipFramesFromScan(scan: ScanResult, utcOffsetMin: number): FrameRecord[] {
  const now = Date.now();
  const out: FrameRecord[] = [];
  scan.devices.forEach((d, i) => {
    if (d.bacnet) {
      out.push({
        id: `ip-bacnet-${d.ip}`,
        ts_utc_ms: now - (scan.devices.length - i) * 1000,
        utc_offset_min: utcOffsetMin,
        source: "ip",
        protocol: "BACnet/IP",
        filter: "bacnet",
        summary: `I-Am ${d.name} · instance ${d.bacnet.instance}${d.bacnet.object_name ? ` · ${d.bacnet.object_name}` : ""}`,
        error: false,
        group_key: `ip-bacnet-${d.ip}`,
        decode: `BACnet I-Am · ${d.ip} · instance ${d.bacnet.instance} · max APDU ${d.bacnet.max_apdu} · ${d.bacnet.segmentation} · vendor ${d.bacnet.vendor_name ?? d.bacnet.vendor_id}`,
        hex: "81 0B .. (Who-Is/I-Am via UDP 47808)",
        explain:
          "What happened: device answered BACnet Who-Is. What it means: BACnet/IP discovery working. What to check: nothing.",
      });
    }
    if (d.modbus) {
      out.push({
        id: `ip-modbus-${d.ip}`,
        ts_utc_ms: now - (scan.devices.length - i) * 900,
        utc_offset_min: utcOffsetMin,
        source: "ip",
        protocol: "Modbus TCP",
        filter: "modbus",
        summary: `${d.name} · unit ${d.modbus.unit_id}${d.modbus.exception ? ` · ${d.modbus.exception}` : " · identified"}`,
        error: !!d.modbus.exception,
        group_key: `ip-modbus-${d.ip}`,
        decode: `Modbus TCP MEI identification · ${d.ip}:502 · ${d.modbus.vendor_name ?? "vendor unknown"}${d.modbus.product_code ? ` · ${d.modbus.product_code}` : ""}${d.modbus.registers.length ? ` · registers ${d.modbus.registers.join(",")}` : ""}`,
        hex: "00 01 00 00 .. (MBAP + FC43 MEI, read-only)",
        explain: d.modbus.exception
          ? "What happened: Modbus device returned an exception. What it means: register/function not supported. What to check: vendor register map and offset."
          : "What happened: Modbus TCP device identified read-only. What it means: communicating. What to check: nothing.",
      });
    }
    if (d.flags.includes("unknown") || d.flags.includes("duplicate-ip")) {
      out.push({
        id: `ip-unknown-${d.ip}`,
        ts_utc_ms: now - (scan.devices.length - i) * 800,
        utc_offset_min: utcOffsetMin,
        source: "ip",
        protocol: "ARP",
        filter: "arp",
        summary: `${d.ip} ${d.flags.includes("duplicate-ip") ? "DUPLICATE IP" : "device alive · identity not yet confirmed"}`,
        error: d.flags.includes("duplicate-ip"),
        group_key: `ip-unknown-${d.ip}`,
        decode: `ARP/host alive · ${d.ip}${d.mac ? ` · MAC ${d.mac}` : ""}${d.vendor ? ` · producer ${d.vendor}` : " · producer not confirmed"}`,
        hex: "FF FF FF FF FF FF .. 08 06 ..",
        explain: d.flags.includes("duplicate-ip")
          ? "What happened: two MAC addresses answer one IP. What it means: address conflict. What to check: identify both devices, re-address one, rescan."
          : "Observation: device is alive; identity not yet confirmed. Confirm owner/purpose or mark known.",
      });
    }
  });
  return out;
}
