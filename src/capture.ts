// Slice 6 capture-driver types mirroring the Rust backend (serde JSON).

import type { FrameRecord } from "./serial";

export interface DriverStatus {
  os: string;
  driver_name: string;
  detected: boolean;
  detail: string;
  paths_checked: string[];
  found_paths: string[];
  install_url: string;
  install_guide: string[];
  permission_note: string;
  live_passive_available: boolean;
  passive_note: string;
  import_supported: boolean;
}

export interface ImportResult {
  file_name: string;
  format: string;
  link_types: number[];
  packet_count: number;
  skipped: number;
  truncated: boolean;
  summary: string;
  frames: FrameRecord[];
}

/** File -> base64 in chunks (capture files can be tens of MB). */
export async function fileToBase64(file: File): Promise<string> {
  const buf = new Uint8Array(await file.arrayBuffer());
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < buf.length; i += chunk) {
    binary += String.fromCharCode(...buf.subarray(i, i + chunk));
  }
  return btoa(binary);
}
