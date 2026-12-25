// Slice 5 session/evidence types mirroring Rust backend (serde JSON).

export interface DeviceRecord {
  key: string;
  name: string;
  ip: string | null;
  mac: string | null;
  vendor: string | null;
  protocol: string;
  zone: string;
  health: number;
  detail: string;
  link: string;
  x: number;
  y: number;
}

export interface SessionFrame {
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
  bookmarked: boolean;
}

export interface RawImage {
  width: number;
  height: number;
  rgb_b64: string;
}

export interface NoteRecord {
  ts_utc_ms: number;
  utc_offset_min: number;
  device: string;
  tag: string;
  text: string;
  photo_name: string | null;
  photo_b64: string | null;
  photo_thumb: RawImage | null;
}

export interface Signature {
  signer: string;
  signed_utc_ms: number;
  timezone: string;
  utc_offset_min: number;
  strokes: [number, number][][];
  image: RawImage | null;
}

export interface SessionData {
  meta: {
    name: string;
    area: string;
    engineer: string;
    number: number;
    report_type: string;
    simulator: boolean;
    created_utc_ms: number;
    updated_utc_ms: number;
    timezone: string;
    utc_offset_min: number;
    health: number;
  };
  settings: unknown;
  devices: DeviceRecord[];
  frames: SessionFrame[];
  health: unknown;
  health_snapshots: unknown[];
  advisor: unknown[];
  advisor_checked: string[];
  notes: NoteRecord[];
  timeline: string[];
  value_snapshots: string[];
  include: Record<string, boolean>;
  signature: Signature | null;
}

export interface SessionSummary {
  path: string;
  name: string;
  area: string;
  engineer: string;
  number: number;
  report_type: string;
  simulator: boolean;
  health: number;
  updated_utc_ms: number;
  devices: number;
  frames: number;
}

export interface Completeness {
  percent: number;
  missing: string[];
  base_name: string;
  sha256: string;
  qr_payload: string;
}

export interface CompareResult {
  new_devices: string[];
  disappeared: string[];
  changed: string[];
  ip_changed: string[];
  health_delta: number;
  summary: string;
}

export interface BundleResult {
  base_name: string;
  directory: string;
  pdf: string;
  basnet: string;
  pcapng: string;
  csv: string;
  zip: string;
  sha256: string;
  completeness: number;
  warnings: string[];
}

/** Read a File as base64 (original bytes, stored in .basnet). */
export function fileToB64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => {
      const s = String(r.result);
      resolve(s.includes(",") ? s.split(",", 2)[1] : s);
    };
    r.onerror = () => reject(r.error);
    r.readAsDataURL(file);
  });
}

/** Downscale an image file to a small RGB bitmap for PDF embedding. */
export function fileToThumb(file: File, maxW = 320): Promise<RawImage> {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => {
      const scale = Math.min(1, maxW / img.width);
      const w = Math.max(1, Math.round(img.width * scale));
      const h = Math.max(1, Math.round(img.height * scale));
      const c = document.createElement("canvas");
      c.width = w;
      c.height = h;
      const ctx = c.getContext("2d")!;
      ctx.fillStyle = "#ffffff";
      ctx.fillRect(0, 0, w, h);
      ctx.drawImage(img, 0, 0, w, h);
      resolve(canvasToRaw(c));
      URL.revokeObjectURL(img.src);
    };
    img.onerror = reject;
    img.src = URL.createObjectURL(file);
  });
}

export function canvasToRaw(c: HTMLCanvasElement): RawImage {
  const ctx = c.getContext("2d")!;
  const data = ctx.getImageData(0, 0, c.width, c.height).data;
  const rgb = new Uint8Array(c.width * c.height * 3);
  for (let i = 0, j = 0; i < data.length; i += 4, j += 3) {
    const a = data[i + 3] / 255;
    rgb[j] = Math.round(data[i] * a + 255 * (1 - a));
    rgb[j + 1] = Math.round(data[i + 1] * a + 255 * (1 - a));
    rgb[j + 2] = Math.round(data[i + 2] * a + 255 * (1 - a));
  }
  let bin = "";
  rgb.forEach((b) => (bin += String.fromCharCode(b)));
  return { width: c.width, height: c.height, rgb_b64: btoa(bin) };
}
