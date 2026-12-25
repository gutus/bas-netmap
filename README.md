# BAS NetMap

A desktop troubleshooting app for Building Automation System (BAS) engineers:
scan the connected IP network (any laptop interface) + serial network, visualize the topology, score
communication health, follow a troubleshooter advisor checklist, and export
PDF evidence with an auto timeline-based filename.

**Status: v0.1.0 — Slice 6 packaging + capture driver** (on top of Slice 5 PDF evidence + sessions,
Slice 4 health + advisor, Slice 3 serial capture and Slice 2 IP discovery). See `CHANGELOG.md`. Rust health engine: overall 0–100 + IP Network /
Serial subscores, confidence from frames/devices/duration, deduction
waterfall with evidence refs, parameters (response avg/p95, jitter, loss,
CRC/framing, timeouts, exceptions, bus/network load, availability, Wi-Fi
signal, MS/TP token rotation), per-device health worst-first. Weights:
silent serial 14 · duplicate IP 10/device · CRC 5+count (cap 12) · bus load
>75% 8 · weak Wi-Fi 8 · latency >100 ms 8 · unknown 2/device (full table in
`health.rs`). The score is a weighted heuristic index for before/after
comparison, not an absolute standard — disclaimer shown in UI. Advisor:
evidence rules Critical→Low with exact checks, evidence frame/device jump,
tick-off persisted in session state, estimated gain, targeted retest of
ticked items only. Watch mode with interval, offline/error-spike alerts,
health trend. Read live values read-only (BACnet present-value/units,
Modbus TCP/RTU FC03/FC04 scaling/units, auto-refresh, evidence snapshots;
write functions rejected). IP tools: subnet calculator, duplicate-IP
finder, free-IP suggestion (verify before assigning), rogue-DHCP best
effort with honest limits. SNMP v2c read-only sysName/ifTable/LLDP-MIB with
community input; simulator virtual SNMP switch + BACnet present-value
responders, labelled SIMULATOR. Serial port enumeration (COMx / /dev/tty.usbserial /
/dev/ttyUSB, USB VID/PID/manufacturer/product, RS485/RS232 adapter guess),
listen-only passive capture that never transmits, active-read polling
(Modbus FC3 / BACnet MS/TP Who-Is only — no write functions), inter-frame
gap framing, Modbus RTU + BACnet MS/TP + raw hex/ASCII decoders with
plain-language explanations, unified IP + serial frame timeline with
grouped errors/bookmarks, RS-485 topology nodes + serial health/advisor
from capture evidence, virtual serial bus simulator (meter/VFD/chiller/
silent slave, CRC/exception faults) through the same pipeline, and basic
.pcapng export (LINKTYPE_USER0) to Downloads. Dependency: serialport
4.10.1 (latest stable checked 2026-12-25, default-features off so Linux
needs no libudev). Real active-probe
discovery on any laptop interface (Ethernet, Wi-Fi, USB tethering/cellular,
VPN, virtual/loopback): interface enumeration with Wi-Fi detail best effort,
ping sweep, ARP table, MAC OUI vendor, reverse DNS/mDNS best effort, TCP
80/443/502 probe, HTTP/HTTPS title, BACnet/IP Who-Is + ReadProperty identity
(object name/model/firmware/vendor), Modbus TCP MEI identification + safe
register read, duplicate-IP/unknown flags, IP health score + advisor findings
from scan evidence, real Ping and Open web UI, and the Safe Apply +
Auto-Restore platform layer (Windows netsh/PowerShell incl. Public/Private,
macOS networksetup, Linux nmcli; dry-run plan + IP-conflict guard first).
Loopback simulator responders (virtual BACnet/IP + Modbus TCP) back the
clearly labelled simulator scan mode and integration tests. 
Real-device behaviour is not claimed verified until bench/site hardware
testing.

## Approved design (locked)

One single unified design, tidied only into a 4-section accordion
(one section open at a time), persistent header with device-local clock fixed
top-right:

1. **Session + Connection Setup** — identity, technical templates
   (IP network: DHCP / Static IP / BACnet/IP / Modbus TCP; Serial: Modbus RTU /
   BACnet MS/TP / Raw Hex/ASCII), saved presets, IP network + serial setup,
   Safe Apply + Auto-Restore.
2. **Health Index + Topology** — health score/waterfall/parameters, real
   visual IP NETWORK + RS-485 topology map, device detail with
   Ping / Open web UI / Read live values / Add note-photo, replay timeline.
3. **Capture Frames + Troubleshooter Advisor** — unified frame timeline,
   grouped errors, decode/explain/bookmark, prioritized checklist + retest.
4. **PDF Evidence + Sessions** — 5-page PDF preview, auto filename/bundle,
   signature-only sign-off (no camera photo — desktop app), session library.

Never change or simplify an approved feature without explicit approval.

## Stack

- Rust + Tauri 2.13 (desktop shell, Windows + macOS + Linux)
- React 19 + TypeScript + Vite (UI)

## Develop

Prerequisites: Node 20+, Rust stable (rustup). Linux also needs Tauri system
libraries, e.g. on Debian/Ubuntu:

```bash
sudo apt install libwebkit2gtk-4.1-dev build-essential curl wget file \
  libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev
```

```bash
npm install
npm run tauri dev     # desktop app (all OS)
npm run dev           # browser-only UI preview on http://localhost:1420
npm run build         # generate icons + typecheck + frontend build
npm run tauri build   # installers for the current OS
```

App icons are generated, not committed as binaries:
`scripts/generate-icons.mjs` (dependency-free) writes the PNG/ICO/ICNS
placeholder icons into `src-tauri/icons/`; `npm run build` and CI run it
automatically. Run `npm run icons` to regenerate manually.

Per OS notes:

- **Windows**: WebView2 runtime (preinstalled on Windows 11), MSVC build tools.
  Changing laptop IP / Public-Private profile needs admin once per session.
- **macOS**: Xcode Command Line Tools. Signing/notarization is a later slice.
- **Linux**: WebKitGTK 4.1 as above; serial ports are `/dev/ttyUSB*`
  (user may need `dialout` group).

## Slice roadmap

1. **Shell/UI + simulator mode + repo/CI** (merged, PR #1)
2. **IP network discovery/topology, Ping/Open web UI real, Safe Apply platform layer** (merged, PR #2)
3. **Serial capture (listen-only default), Modbus RTU / BACnet MS/TP / raw decode, pcapng** (merged, PR #3)
4. **Health engine + advisor rules + retest + watch + live values + IP tools/SNMP** (merged, PR #4)
5. **PDF evidence + signature + bundle + session store/compare/trend** (merged, PR #5)
6. **Packaging + capture-driver detect/guide + pcap import + hardware-test readiness** ← this slice
   (signing certificates and bench/site hardware verification remain open gates)

## Testing approach

Simulators first (no test hardware yet): virtual BACnet/IP and Modbus
TCP/RTU devices, virtual serial bus, fault injection (timeout, CRC,
exception, silent slave, unknown/IP-conflict), recorded frame fixtures.
Bench and site hardware verification are later gates; protocol support is
only claimed as verified after real-device testing.

## Capture driver

Passive IP network capture is optional. Active probes and serial capture work
without a driver. NetMap detects Npcap (Windows, install paths + registry) /
libpcap (macOS/Linux library paths) in Section 1 and guides install from the
official site when missing. Free Npcap is **never bundled** (redistribution
needs an OEM license). Live passive capture is not compiled into v0.1.0
(a `pcap` dependency would break CI without libpcap dev libraries); instead
**Section 3 → Import .pcap/.pcapng** decodes Wireshark/tcpdump/SPAN captures
(ARP, BACnet/IP Who-Is/I-Am, Modbus TCP incl. exceptions, ICMP, other
UDP/TCP, and BAS NetMap LINKTYPE_USER0 serial exports) into the unified
timeline — import needs no driver. Mirror/SPAN port + admin/CAP_NET_RAW/
access_bpf permission notes are shown in-app.

## Slice 2 usage

- **Simulator mode** (default): Start scan starts loopback virtual
  BACnet/IP + Modbus TCP responders and discovers them — labelled
  SIMULATOR, never a real site. Sample topology/fault injection remain.
- **Real interface mode**: pick the laptop interface in Section 1
  (Ethernet/Wi-Fi/tether/VPN/virtual), confirm the scan range, Start scan.
  Probes are active and read-only, bounded (max /22 range, bounded
  concurrency/timeouts), and only touch the selected interface/range.
  Wi-Fi client isolation and VPN routing limits are warned in-app.
- **Safe Apply**: Test connection builds a dry-run plan with IP-conflict
  guard and exact OS commands; Apply asks for confirmation and may need
  admin/root; Restore returns the snapshot. Auto-restore on session close
  uses the same restore path.

## Slice 3 usage

- **Simulator mode**: Start serial capture runs the virtual RS-485 bus
  (or MS/TP trunk when that protocol is selected) with fault injection —
  labelled SIMULATOR. Frames, grouping, decode/explain, topology,
  serial health and advisor all react live.
- **Real interface mode**: pick the detected serial port in Section 1,
  set protocol/baud/format/range, Start capture. **Listen-only** (default)
  is passive and never transmits — safest on a live bus. **Active-read**
  asks for confirmation, then sends only read-only Modbus FC3 polls or
  BACnet MS/TP Who-Is; timeouts are flagged per slave.
- **Export .pcapng** writes captured serial frames to Downloads
  (LINKTYPE_USER0 with per-packet protocol/summary comments) for
  Wireshark. The full evidence bundle is Slice 5 (below).
- Linux: user may need `dialout` group for /dev/ttyUSB* access.

## Slice 4 usage

- Health/advisor update automatically from scan + capture evidence (or
  simulator faults when no real evidence). Tick fixed advisor items, then
  **Retest after fixes** re-polls only those items; serial items on real
  hardware need a fresh listen-only capture or confirmed active-read —
  health is never faked.
- **Watch mode** (header/Section 2): choose interval; rescans run in the
  background, offline/error-spike/health-drop alerts land in Section 2 +
  timeline, trend sparkline builds per cycle.
- **Read live values**: select a device, set BACnet object or Modbus
  unit/address/scaling, read or auto-refresh, snapshot values for evidence.
- **IP tools + SNMP** card (Section 2): subnet calculator, duplicate/free-IP
  from current scan, rogue-DHCP check, switch SNMP/LLDP probe (simulator
  mode probes the virtual switch). Free-IP and DHCP results carry their
  limits in the UI — verify before acting on a live network.

## Safety rules

- Serial listen-only is the passive default and must not transmit.
- Live-value reading is strictly read-only.
- No write/command tools in V1.
- Sample/simulator data is illustrative only, never a real site.
- Scanning only the user-selected interface/range; read-only probes;
  no credential handling (web UI login stays in the browser).
- Unmanaged-switch topology is inferred; SNMP/LLDP confirms switch ports.
- Health score is a comparison index, not an absolute standard.

## Slice 5 usage

- **Sessions**: Save/autosave writes `.basnet` (SQLite, WAL, schema v1) to
  `Documents/BAS NetMap/Sessions/sessionNNN.basnet` — meta/settings/devices/
  frames/health snapshots/advisor+tick state/notes+photo originals/timeline/
  signature. Autosave is debounced during scan/capture/watch. Session
  library (Section 4) reopens offline (LIVE vs OFFLINE labelled), compares
  new/disappeared/changed/IP-changed + health delta, and shows health trend.
- **PDF evidence**: 5 pages — cover/health/executive summary + QR, deduction
  waterfall + vector topology, inventory, bookmarked frames + checklist +
  notes/photos, auto timeline + signature-only sign-off (draw or upload
  image; **no camera-photo sign-off**). SHA-256 footer on every page; hash =
  canonical JSON evidence payload (photo hashes included, image bytes
  excluded), QR payload `BASNETMAP1|session=…|health=…|sha256=…|file=…`.
  Report types, include toggles, completeness meter (missing signature warns,
  export still possible), auto filename from session/area/engineer/health/
  type/number with device-local datetime; timezone + UTC offset printed.
- **Bundle**: same base name `.pdf/.basnet/.pcapng/.csv` filed under
  `Documents/BAS NetMap/Evidence/YYYY/MM/Site/` plus one `.zip`.
- **Notes/photos**: tagged device notes with before/after photo attach;
  originals stored in `.basnet`, thumbnails embedded in PDF.
- Dependencies (latest stable checked 2026-12-25): rusqlite 0.44 (bundled
  SQLite), sha2 0.11, qrcode 0.15, zip 9.10, base64 0.23. PDF is written by
  a small vector writer in `evidence.rs` (printpdf-equivalent for this fixed
  layout; uncompressed streams keep evidence text inspectable).

## Install (v0.1.0)

Installers are produced by the release workflow (tag `v*` → draft GitHub
release): Windows NSIS `.exe` (current-user, no admin) + MSI, macOS `.dmg`,
Linux AppImage + `.deb`. Bundle targets/category/`.basnet` file association
are configured in `src-tauri/tauri.conf.json`; release profile is thin-LTO +
stripped. Builds are **unsigned** in v0.1.0: Windows SmartScreen and macOS
Gatekeeper (right-click → Open) will warn until signing certificates are
added. The release workflow file itself must be pasted into
`.github/workflows/release.yml` by the repo owner (the Muse GitHub
integration cannot push workflow files).

## Slice 6 usage

- **Section 1 → Passive capture driver**: detected/missing status, official
  download guide, permission + SPAN notes, re-check button.
- **Section 3 → Import .pcap/.pcapng**: pick a Wireshark/tcpdump capture
  (≤64 MB, first 5,000 frames kept); decoded frames join the unified
  timeline with source `import`, can be bookmarked as PDF evidence and are
  saved into the `.basnet` session. Clear-import button removes them.
- **Hardware testing**: follow `docs/HARDWARE-TEST.md` (bench → site,
  safety rules, expected results, record template). Until that passes on
  real controllers/meters/switches/adapters, protocol support is
  simulator-verified only — not claimed hardware-tested.
