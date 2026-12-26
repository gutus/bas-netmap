# Changelog

## v0.2.1 — 2026-12-26 (signature fix)

- Fixed drawn signature missing from PDF sign-off page: stroke was
  cleared before React state updater ran, saving an empty stroke
  while still marking signed. Stroke is now snapshotted on
  pointer-up; a signature record with no marks counts as unsigned
  in completeness. Drag-only signing unchanged.

## v0.2.0 — 2026-12-25 (Mac-trial evaluations)

- Removed simulator function, sample data and development jargon from
  the shipped app; blank session/area/engineer, health "—" until real
  evidence. Test responders compile only under `cfg(test)`.
- Topology: auto-detected Star/Ring/Bus/Tree with confidence and
  rationale, unsupported indicators inactive, freely draggable
  balloons persisted in session/PDF, reserved zone titles.
- Producer from MAC on balloon/detail via bundled offline IEEE MA-L
  OUI database (40,787 prefixes, retrieved 2026-12-25 from
  standards-oui.ieee.org); randomized MAC stated plainly; model never
  guessed from MAC.
- Contextual device actions; Read live values starts empty.
- Troubleshooter tools replace generic IP tools: duplicate IP, rogue
  DHCP, free-IP finder (subnet calculator inside), BACnet discovery,
  Modbus unit scan, gateway/DNS test, SNMP/LLDP with empty community.
- Expected-protocols selection (default none) drives advisor/health;
  no BACnet/Modbus advice without expectation or evidence. ARP alive
  is an observation, not an error; filters only for protocols present;
  advisor grouped by root cause with ranked causes and dismiss reason.
- PDF: notes + photo evidence above sign pad; signature captures only
  on pointer-down drag (hover draws nothing); completeness lists
  missing items only; blank identity warned, never sample-filled.

## v0.1.0 — 2026-12-25 (first packaged release)

BAS NetMap desktop app for BAS engineers: scan the connected IP network
(any laptop interface) + serial buses, visualize topology, score
communication health, follow a troubleshooter advisor, and export
signed PDF evidence. Windows + macOS + Linux from one Rust/Tauri +
React codebase. Read-only by design: serial listen-only is the passive
default; no write/command tools.

### Included (Slices 1–6)

- **Unified 4-section accordion UI** (locked approved design):
  Session + Connection Setup · Health Index + Topology ·
  Capture Frames + Troubleshooter Advisor · PDF Evidence + Sessions.
  Persistent header with device-local clock fixed top-right
  (timezone + UTC offset; UTC stored internally), LIVE/OFFLINE state,
  field mode.
- **IP network discovery** on any interface (Ethernet, Wi-Fi with
  SSID/band/signal/channel, USB tethering/cellular, VPN, virtual):
  ping sweep, ARP/MAC vendor, reverse DNS/mDNS, TCP/web-UI detection,
  BACnet/IP Who-Is + ReadProperty identity, Modbus TCP identification,
  duplicate-IP/unknown flags, Safe Apply + Auto-Restore with
  IP-conflict guard (Windows Public/Private, macOS, Linux).
- **Serial capture**: port enumeration (COMx / cu.usbserial / ttyUSB,
  USB VID/PID), listen-only passive capture that never transmits,
  active-read only (Modbus FC3 / BACnet MS/TP Who-Is), Modbus RTU +
  BACnet MS/TP + raw hex/ASCII decoders with CRC validation and
  plain-language explanations, grouped errors, bookmarks, bus load,
  `.pcapng` export.
- **Health + advisor**: 0–100 index with IP Network / Serial
  subscores, confidence, deduction waterfall, parameters
  (latency/jitter/loss/CRC/timeouts/exceptions/load/availability/
  Wi-Fi signal/MS/TP token rotation), per-device health, prioritized
  checklist with evidence jump, tick-off, estimated gain, targeted
  retest; watch mode alerts + trend; read live values (read-only
  BACnet present-value, Modbus scaling); IP tools (subnet, duplicate,
  free-IP, rogue-DHCP best effort); SNMP/LLDP confirmed-link mapping.
- **PDF evidence + sessions**: `.basnet` SQLite session store
  (autosave, offline reopen, compare diff, health trend), 5-page PDF
  with SHA-256 footer + QR hash verify, report types, include
  toggles, completeness meter, signature-only sign-off (draw/upload,
  no camera photo), auto timeline filename, same-basename bundle
  `.pdf/.basnet/.pcapng/.csv` + zip under `Evidence/YYYY/MM/Site/`,
  tagged notes + before/after photos.
- **Packaging (Slice 6)**: installers configured for Windows
  NSIS (current-user) + MSI, macOS app + DMG (unsigned — see below),
  Linux AppImage + deb; `.basnet` file association; release profile
  (thin LTO, stripped). Icons are generated placeholders, not
  committed binaries.
- **Capture driver (Slice 6)**: optional-driver detection + guided
  install (Npcap on Windows, libpcap on macOS/Linux) in Section 1.
  Free Npcap is **never bundled** (redistribution needs an OEM
  license). Live passive capture is not compiled into v0.1.0;
  instead, **Import .pcap/.pcapng** (Section 3) decodes
  Wireshark/tcpdump/SPAN captures — ARP, BACnet/IP, Modbus TCP, ICMP,
  other UDP/TCP, plus BAS NetMap LINKTYPE_USER0 serial exports —
  into the unified timeline. Import needs no driver.
- **Hardware-test readiness**: `docs/HARDWARE-TEST.md` bench/site
  checklist + record template; readiness panel in Section 1.
- **Simulator mode** (clearly labelled): virtual BACnet/IP + Modbus
  TCP/RTU + MS/TP devices, fault injection, for training and tests.

### Known limitations / not yet verified

- Real hardware behaviour (controllers, meters, VFDs, managed
  switches, USB-RS485 adapters, site Wi-Fi) is **not yet verified** —
  bench/site gates in `docs/HARDWARE-TEST.md` must pass before
  protocol support is claimed as tested.
- Installers are built by CI/release workflow; macOS build is
  **unsigned/not notarized** (Gatekeeper right-click → Open) and
  Windows installers are unsigned (SmartScreen prompt) until signing
  certificates are added.
- Live passive IP capture is not in v0.1.0 (driver detect + guide +
  capture-file import instead; see above).
- Health score is a weighted heuristic index for before/after
  comparison, not an absolute standard.
- Unmanaged-switch topology is inferred; true port mapping needs
  managed-switch SNMP/LLDP.
