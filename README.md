<div align="center">

# BAS NetMap

### See the network. Find the fault. Prove the fix.

A desktop troubleshooter for Building Automation System (BAS) engineers.
Scan the connected IP and serial networks, visualize the topology, score
communication health, follow an advisor checklist, and export signed PDF
evidence. Read-only by design. No account, no telemetry.

[![CI](https://github.com/gutus/bas-netmap/actions/workflows/ci.yml/badge.svg)](https://github.com/gutus/bas-netmap/actions/workflows/ci.yml)
![Version](https://img.shields.io/badge/version-v0.2.1-blue)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey)
![Built with](https://img.shields.io/badge/built%20with-Rust%20%2B%20Tauri-orange)

**[Download](#download)** · **[Features](#features)** · **[Install](#install)** ·
**[Protocols](#protocols)** · **[Known issues](#known-issues)** ·
**[Build from source](#build-from-source)** · **[Changelog](CHANGELOG.md)** ·
**[Hardware test](docs/HARDWARE-TEST.md)**

</div>

> [!NOTE]
> Read [Known issues](#known-issues) before you install. Builds are
> currently unsigned, so your OS will warn on first open — the steps are
> under [First open](#first-open-unsigned-builds).

![BAS NetMap Health Index and Topology — sample session "Tony Stark Labs"](docs/screenshots/health-topology.png)

*Health Index + Topology, sample session “Tony Stark Labs · Control Room”.
The shipped app starts blank — no sample data, no simulator.*

## Why BAS NetMap

- **Blank and honest.** No simulator, sample devices, dummy values or
  development jargon in the shipped app. Health shows “—” until real
  evidence exists.
- **Evidence, not guesses.** Topology detection shows its confidence and
  why; physical cabling is never claimed without proof. A device's
  producer is read from its MAC address; its model is never guessed.
- **Read-only and safe.** Serial listen-only by default and never
  transmits in that mode. Live values are read, never written. There are
  no write or command tools.
- **Proof for handover.** One evidence bundle: signed PDF report,
  `.basnet` session, `.pcapng` capture and CSV device list, with a
  SHA-256 hash in every PDF footer.
- **Everything stays on your laptop.** No account, no server, no
  analytics, no telemetry.

## Features

One window, four sections in an accordion (one open at a time), with a
persistent header showing the session and your device-local clock:

1. **Session + Connection Setup** — session/area/engineer identity,
   consistent technical templates (IP network: DHCP / Static IP /
   BACnet/IP / Modbus TCP; serial: Modbus RTU / BACnet MS/TP /
   Raw Hex/ASCII), your own saved presets, expected-protocol selection,
   and Safe Apply + Auto-Restore for laptop network settings.
2. **Health Index + Topology** — a 0–100 communication health score with
   IP Network and Serial RS-485 subscores, a deduction waterfall that
   explains every lost point, and a real visual topology map.
   - Discovery on **any laptop interface**: Ethernet, Wi-Fi, USB
     tethering, VPN and virtual interfaces — not Ethernet only.
   - **Auto-detected topology**: Star / Ring / Bus / Tree shown as a
     possibility with confidence and rationale; unsupported types stay
     inactive. Balloons drag freely to match the site layout and their
     positions are saved.
   - **Producer from MAC** on every balloon, from a bundled offline
     IEEE MA-L OUI database (40,787 prefixes, no internet needed).
     Randomized MACs are stated plainly as untraceable.
   - Contextual device actions only: Ping, Open web UI, Read live
     values (read-only), Add note/photo. Controls for actions you did
     not choose stay hidden; there are no dummy initial values.
   - **Troubleshooter tools**: duplicate IP, rogue DHCP, free-IP finder
     (subnet calculator inside), BACnet discovery, Modbus unit scan,
     gateway/DNS test, and switch SNMP/LLDP. Every result feeds the
     advisor, health score and PDF.
3. **Capture Frames + Troubleshooter Advisor** — one unified IP + serial
   frame timeline. A device answering ARP is an observation, not an
   error. Filters appear only for protocols actually present; repeated
   errors are grouped; click a frame for decode, raw hex and a
   plain-language explanation. The advisor is rich but
   expectation-based: no BACnet or Modbus advice unless you marked the
   protocol expected or evidence exists. Each item carries severity,
   evidence, ranked causes, exact checks and a retest.
4. **PDF Evidence + Sessions** — a concise 5-page PDF (cover and health,
   deduction waterfall and topology, device inventory, bookmarked frames
   and checklist, timeline and sign-off), notes and photo evidence above
   a drag-only signature pad (hover draws nothing), an auto
   timeline-based filename, and a session library with offline reopen,
   compare and health trend.

| Capture Frames + Troubleshooter Advisor | PDF Evidence + Sessions |
| --- | --- |
| ![Capture Frames and Troubleshooter Advisor — sample session "Tony Stark Labs"](docs/screenshots/capture-advisor.png) | ![PDF Evidence and Sessions — sample session "Tony Stark Labs"](docs/screenshots/pdf-evidence.png) |

*Sample session “Tony Stark Labs · Control Room” shown above. The
shipped app starts blank — no sample data, no simulator.*

## Download

Installers are built by the release workflow for **v0.2.1** and attached
to the GitHub release (currently a draft, visible to the repository
owner):

| System | Package | Use it for |
| --- | --- | --- |
| Windows | NSIS `.exe` / MSI | Site laptop; NSIS installs per-user, no admin |
| macOS | Universal `.dmg` | Intel **and** Apple Silicon, one file |
| Linux | AppImage / `.deb` | Ubuntu/Debian and similar |

**Requirements** — Windows 10/11 with WebView2 (preinstalled on
Windows 11), macOS 11 or later, or Linux with WebKitGTK 4.1. A USB-RS485
adapter for serial work. No internet connection is needed to use the
app; the OUI database and everything else work offline.

### First open (unsigned builds)

Builds are currently **unsigned / not notarized**, so the OS warns on
first open. That is expected until signing certificates are added; it
does not mean the build is broken.

- **macOS Gatekeeper**: double-clicking shows *“BAS NetMap.app” cannot be
  opened because it is from an unidentified developer*. Click **OK**,
  then in Applications **right-click BAS NetMap.app → Open → Open**.
  Needed once per new version. If that option does not appear:
  **System Settings → Privacy & Security → Open Anyway**. Permanent fix:
  Apple Developer ID signing + notarization.
- **Windows SmartScreen**: choose **More info → Run anyway** on first
  run, for the same reason (no code-signing certificate yet).

## Install

- **Windows**: run the NSIS `.exe` (current-user install) or the MSI.
- **macOS**: open the `.dmg`, drag **BAS NetMap.app** to Applications,
  then follow the first-open steps above.
- **Linux**: run the AppImage, or install the `.deb`. Serial ports are
  `/dev/ttyUSB*`; your user may need the `dialout` group.
- **Your data**: sessions live in `Documents/BAS NetMap/Sessions/`
  (`.basnet` files) and evidence bundles under
  `Documents/BAS NetMap/Evidence/YYYY/MM/Site/`. Nothing leaves the
  machine.
- **Uninstall**: remove the app as usual for your OS. Your sessions and
  evidence in Documents are kept unless you delete them.

## Protocols

| Protocol | What BAS NetMap does | Good to know |
| --- | --- | --- |
| BACnet/IP | Who-Is discovery, device identity, read-only present-value reads | Broadcast may not cross a Wi-Fi AP or VPN; the app warns you |
| BACnet MS/TP | Listen-only capture, token/Poll/Who-Is/I-Am decode, CRC checks | Active-read sends Who-Is only, after confirmation |
| Modbus TCP | Unit scan, read-only register reads (FC03/FC04) | Write function codes are rejected |
| Modbus RTU | Listen-only capture, exception/CRC/framing decode, read-only polls in active-read | Listen-only is the default and never transmits |
| Raw Hex/ASCII | Capture and inspect unknown serial traffic | For undocumented devices on the bus |
| SNMP / LLDP | Read-only switch probe; confirms real switch ports | Only with a device selected and a community you enter |
| `.pcap` / `.pcapng` | Import Wireshark/tcpdump/SPAN captures into the timeline | Live passive capture is not compiled in; see below |

Honest limits: on an unmanaged switch, topology is inferred from
evidence, not proven cabling — true switch-port mapping needs a managed
switch with SNMP/LLDP. The health score is a weighted comparison index
for before/after and visit-to-visit use, not an absolute standard.
Wi-Fi client isolation can hide devices from discovery; the advisor
says so instead of inventing faults.

### Capture driver

Passive IP capture is optional; active probes and serial capture work
without a driver. BAS NetMap detects Npcap (Windows) / libpcap
(macOS/Linux) and guides installation from the official site when
missing. Free Npcap is **never bundled** (redistribution needs an OEM
license). Live passive capture is not compiled in; instead,
**Section 3 → Import .pcap/.pcapng** decodes existing captures
(≤ 64 MB, first 5,000 frames) into the unified timeline.

## Known issues

- Builds are **unsigned / not notarized**; Gatekeeper and SmartScreen
  warn on first open (steps above).
- **Real-hardware bench testing is still pending** — USB-RS485 adapters,
  BACnet/Modbus controllers and managed switches. Follow
  [docs/HARDWARE-TEST.md](docs/HARDWARE-TEST.md). Until that passes,
  protocol support is verified by automated tests and a real Mac IP
  scan, not claimed hardware-tested.
- Live passive packet capture is not compiled in; use pcap import.
- Changing laptop IP / network profile may need administrator
  permission once per session.

## Privacy

Everything stays on your device. BAS NetMap has no account, no server of
its own, no analytics and no telemetry. It talks only to the network and
serial bus you select, within the scan range you confirm. Controller web
UI logins stay in your browser; BAS NetMap never saves credentials.

## Build from source

Prerequisites: **Node 24** (latest LTS), Rust stable via rustup. Linux
also needs the Tauri system libraries, e.g. on Debian/Ubuntu:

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

Stack: Rust + Tauri 2.13 desktop shell, React 19 + TypeScript + Vite UI.
App icons are generated by `scripts/generate-icons.mjs`, not committed
as binaries. Per OS: Windows needs WebView2 and MSVC build tools; macOS
needs Xcode Command Line Tools.

## Responsible use

Scan and capture only networks and buses you are authorized to test.
Probes are read-only and bounded to the interface and range you select;
serial listen-only is the passive default. BAS NetMap is a
troubleshooting aid — verify findings before changing a live building
system.

## License

To be decided by the repository owner. No license is granted yet.
