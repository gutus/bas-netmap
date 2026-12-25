# BAS NetMap

A desktop troubleshooting app for Building Automation System (BAS) engineers:
scan the connected Ethernet + serial network, visualize the topology, score
communication health, follow a troubleshooter advisor checklist, and export
PDF evidence with an auto timeline-based filename.

**Status: Slice 1 — app shell + simulator mode.** The complete approved
unified design is implemented as the UI shell with clearly labelled
simulator/sample data and fault injection. Real discovery/capture arrives in
later slices. Nothing in Slice 1 claims real-device support.

## Approved design (locked)

One single unified design, tidied only into a 4-section accordion
(one section open at a time), persistent header with device-local clock fixed
top-right:

1. **Session + Connection Setup** — identity, technical templates
   (Ethernet: DHCP / Static IP / BACnet/IP / Modbus TCP; Serial: Modbus RTU /
   BACnet MS/TP / Raw Hex/ASCII), saved presets, Ethernet + serial setup,
   Safe Apply + Auto-Restore.
2. **Health Index + Topology** — health score/waterfall/parameters, real
   visual Ethernet + RS-485 topology map, device detail with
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

1. **Shell/UI + simulator mode + repo/CI** ← this slice
2. Ethernet discovery/topology, Ping/Open web UI real, Safe Apply platform layer
3. Serial capture (listen-only default), Modbus RTU / BACnet MS/TP / raw decode
4. Health engine + advisor rules + retest
5. PDF evidence + signature + bundle + session store/compare/trend
6. Packaging, signing, bench/site hardware verification

## Testing approach

Simulators first (no test hardware yet): virtual BACnet/IP and Modbus
TCP/RTU devices, virtual serial bus, fault injection (timeout, CRC,
exception, silent slave, unknown/IP-conflict), recorded frame fixtures.
Bench and site hardware verification are later gates; protocol support is
only claimed as verified after real-device testing.

## Capture driver

Passive Ethernet capture is optional. Active probes and serial capture work
without a driver. NetMap will detect Npcap (Windows) / libpcap
(macOS/Linux), enable passive capture when present, and guide install when
missing. Free Npcap is **not** bundled (redistribution needs an OEM license).

## Safety rules

- Serial listen-only is the passive default and must not transmit.
- Live-value reading is strictly read-only.
- No write/command tools in V1.
- Sample/simulator data is illustrative only, never a real site.
- Unmanaged-switch topology is inferred; SNMP/LLDP confirms switch ports.
- Health score is a comparison index, not an absolute standard.
