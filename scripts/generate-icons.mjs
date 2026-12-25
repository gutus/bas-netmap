// Generate BAS NetMap placeholder app icons (PNG / ICO / ICNS).
//
// Binary icons are intentionally not committed to git; this dependency-free
// script regenerates them deterministically before local builds and in CI:
//   node scripts/generate-icons.mjs
// `npm run build` runs it automatically (see package.json).
import { deflateSync } from "node:zlib";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const outDir = join(dirname(fileURLToPath(import.meta.url)), "..", "src-tauri", "icons");
mkdirSync(outDir, { recursive: true });

// --- CRC32 (PNG chunks) ---------------------------------------------------
const crcTable = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
function crc32(buf) {
  let c = 0xffffffff;
  for (const byte of buf) c = crcTable[(c ^ byte) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function pngChunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length);
  const body = Buffer.concat([Buffer.from(type, "ascii"), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(body));
  return Buffer.concat([len, body, crc]);
}

// --- Icon artwork: dark blueprint tile, cyan topology nodes + links -------
const BG = [11, 18, 32, 255]; // #0b1220
const LINK = [56, 189, 248, 255]; // #38bdf8
const NODE = [74, 222, 128, 255]; // #4ade80
const NODE_WARN = [251, 191, 36, 255]; // #fbbf24
// Node positions in unit space; last node is the amber "warning" device.
const NODES = [
  [0.5, 0.32],
  [0.24, 0.58],
  [0.76, 0.58],
  [0.5, 0.8],
];
const LINKS = [
  [0, 1],
  [0, 2],
  [0, 3],
  [1, 3],
  [2, 3],
];
function distToSegment(px, py, [ax, ay], [bx, by]) {
  const dx = bx - ax;
  const dy = by - ay;
  const t = Math.max(0, Math.min(1, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)));
  return Math.hypot(px - (ax + t * dx), py - (ay + t * dy));
}
function pixel(x, y, size) {
  const u = (x + 0.5) / size;
  const v = (y + 0.5) / size;
  // Rounded-corner tile.
  const r = 0.18;
  const cx = Math.max(r, Math.min(1 - r, u));
  const cy = Math.max(r, Math.min(1 - r, v));
  if (Math.hypot(u - cx, v - cy) > r) return [0, 0, 0, 0];
  for (let i = 0; i < NODES.length; i++) {
    if (Math.hypot(u - NODES[i][0], v - NODES[i][1]) < 0.085) {
      return i === NODES.length - 1 ? NODE_WARN : NODE;
    }
  }
  for (const [a, b] of LINKS) {
    if (distToSegment(u, v, NODES[a], NODES[b]) < 0.022) return LINK;
  }
  return BG;
}
function makePng(size) {
  const raw = Buffer.alloc(size * (1 + size * 4));
  let o = 0;
  for (let y = 0; y < size; y++) {
    raw[o++] = 0; // filter: none
    for (let x = 0; x < size; x++) {
      const [r, g, b, a] = pixel(x, y, size);
      raw[o++] = r;
      raw[o++] = g;
      raw[o++] = b;
      raw[o++] = a;
    }
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // colour type RGBA
  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    pngChunk("IHDR", ihdr),
    pngChunk("IDAT", deflateSync(raw, { level: 9 })),
    pngChunk("IEND", Buffer.alloc(0)),
  ]);
}

// ICO: single 256x256 PNG-compressed entry (Windows Vista+ format).
function makeIco(png256) {
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0); // reserved
  header.writeUInt16LE(1, 2); // type: icon
  header.writeUInt16LE(1, 4); // image count
  const entry = Buffer.alloc(16);
  entry[0] = 0; // width 256
  entry[1] = 0; // height 256
  entry[2] = 0; // palette colours
  entry[3] = 0; // reserved
  entry.writeUInt16LE(1, 4); // colour planes
  entry.writeUInt16LE(32, 6); // bits per pixel
  entry.writeUInt32LE(png256.length, 8);
  entry.writeUInt32LE(header.length + entry.length, 12);
  return Buffer.concat([header, entry, png256]);
}

// ICNS: PNG entries (ic07=128, ic08=256, ic09=512, ic10=1024@2x omitted).
function makeIcns(entries) {
  const chunks = entries.map(([type, png]) => {
    const head = Buffer.alloc(8);
    head.write(type, 0, "ascii");
    head.writeUInt32BE(8 + png.length, 4);
    return Buffer.concat([head, png]);
  });
  const total = 8 + chunks.reduce((n, c) => n + c.length, 0);
  const header = Buffer.alloc(8);
  header.write("icns", 0, "ascii");
  header.writeUInt32BE(total, 4);
  return Buffer.concat([header, ...chunks]);
}

const png32 = makePng(32);
const png128 = makePng(128);
const png256 = makePng(256);
const png512 = makePng(512);

writeFileSync(join(outDir, "32x32.png"), png32);
writeFileSync(join(outDir, "128x128.png"), png128);
writeFileSync(join(outDir, "128x128@2x.png"), png256);
writeFileSync(join(outDir, "icon.png"), png512);
writeFileSync(join(outDir, "icon.ico"), makeIco(png256));
writeFileSync(
  join(outDir, "icon.icns"),
  makeIcns([
    ["ic07", png128],
    ["ic08", png256],
    ["ic09", png512],
  ]),
);
console.log(`Generated icons in ${outDir}`);
