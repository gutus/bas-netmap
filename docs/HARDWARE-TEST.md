# BAS NetMap — Hardware Bench-Test Checklist

Purpose: verify BAS NetMap v0.1.0 against real equipment before trusting
it on a live site. Simulator results are **not** hardware verification.
Work top to bottom, tick each item, and record results in the template
at the end. Export a PDF evidence bundle (BeforeFix) at the start and
(AfterFix / RoutineCheck) at the end.

## Safety rules (read first)

- [ ] Bench first, site second. First run on isolated bench equipment,
      not a live plant network.
- [ ] Serial: **listen-only is the default and never transmits.** Keep it
      listen-only on any live bus. Active-read only on the bench, or on
      site with explicit permission — it sends read-only polls only
      (Modbus FC3 / BACnet MS/TP Who-Is); no write functions exist.
- [ ] IP scan only the subnet you own/are assigned. Get site permission
      before scanning a customer network.
- [ ] Safe Apply: snapshot first, IP-conflict guard must pass, and
      confirm Auto-Restore returned the laptop to its previous
      IP/gateway/DNS/profile afterwards.
- [ ] Never enter controller credentials into BAS NetMap (it has no
      credential fields). Web UI login stays in the browser.
- [ ] RS-485 wiring with power off where the site rules require it;
      check A/B polarity and common ground before energising.

## 1. Laptop + install (per OS)

Test on each OS you will deploy: Windows, macOS, Linux.

- [ ] Installer installs cleanly:
      Windows NSIS `.exe` (current-user, no admin) and MSI;
      macOS `.dmg` (currently unsigned / not notarized — Gatekeeper
      shows *“BAS NetMap.app” cannot be opened because it is from an
      unidentified developer*; click **OK**, then right-click
      **BAS NetMap.app → Open → Open**, once per new version; fallback
      **System Settings → Privacy & Security → Open Anyway**. Permanent
      fix is Apple Developer ID signing + notarization. Windows
      equivalent: SmartScreen **More info → Run anyway**);
      Linux AppImage (chmod +x) and `.deb`.
- [ ] App opens, header clock shows **device-local** date/time +
      timezone + UTC offset, fixed top-right; elapsed timer runs.
- [ ] `.basnet` file association registered (double-click a saved
      session file — note whether it opens BAS NetMap; in-app
      Session library → Open is the supported path in v0.1.0).
- [ ] Section 1 interface list shows the real adapters:
      Ethernet (built-in/USB), Wi-Fi (SSID/band/signal/channel where the
      OS exposes it), USB tethering/cellular, VPN, virtual/loopback.
- [ ] Serial adapter list shows the USB-RS485/RS232 adapter with
      VID/PID/manufacturer where available
      (Windows `COMx`, macOS `/dev/cu.usbserial…`, Linux `/dev/ttyUSBx`;
      Linux user in `dialout` group).
- [ ] Capture-driver panel (Section 1): status matches reality —
      Npcap detected/not on Windows, libpcap on macOS/Linux — and the
      official-download button opens the right page. Free Npcap is not
      bundled; install it yourself if you want Wireshark live capture.

## 2. IP network discovery (bench switch + devices)

Bench setup: laptop + unmanaged switch + at least one BACnet/IP
controller and one Modbus TCP device (or gateway), known IPs.

- [ ] Ethernet: Start scan finds every bench device with IP, MAC,
      vendor (OUI), hostname where available.
- [ ] BACnet/IP device shows instance, object name, model, firmware,
      vendor from Who-Is/I-Am + ReadProperty (read-only).
- [ ] Modbus TCP device identified (MEI / safe register read), unit ID
      shown; no writes sent (verify in Wireshark if available:
      FC43/FC03 reads only).
- [ ] Web UI detected (80/443 + page title); **Open web UI** opens the
      browser; **Ping** shows continuous latency/loss/jitter and feeds
      health; ICMP-blocked device shows the firewall note, not false
      offline.
- [ ] Unknown device: plug in an unconfigured device → flagged unknown
      in topology + advisor. Duplicate IP: set two bench devices to the
      same IP (bench only) → duplicate-IP finding appears.
- [ ] Wi-Fi: repeat scan over Wi-Fi; note any devices hidden by client
      isolation and that the advisor warning matches. BACnet broadcast
      behaviour across the AP recorded.
- [ ] VPN/tethering interface (if used in the field): scan works
      routed-only; broadcast-discovery limit warning shown.
- [ ] Safe Apply on the bench interface: dry-run plan correct,
      conflict guard blocks an in-use IP, Apply + post-tests
      (link → gateway → Who-Is → Modbus poll) pass, Restore returns
      the original settings. Windows Public/Private toggle respected.
- [ ] Watch mode: unplug a device → offline alert + timeline entry;
      plug back → recovery; health trend updates.

## 3. Managed switch SNMP / LLDP + mirror port

- [ ] SNMP v2c probe (read-only community) returns sysName/sysDescr,
      interface table; LLDP neighbours map devices to switch ports and
      topology links upgrade from inferred (dashed) to confirmed
      (solid).
- [ ] Wrong community / SNMP disabled → honest error, no crash, links
      stay inferred.
- [ ] Mirror/SPAN port configured to the laptop: Wireshark/tcpdump
      capture saved as `.pcapng`, then **Section 3 → Import
      .pcap/.pcapng** decodes ARP / BACnet/IP (Who-Is, I-Am instance) /
      Modbus TCP (incl. exceptions) into the timeline; bookmark a
      frame and confirm it lands in the PDF evidence.

## 4. Serial RS-485 / RS-232

Bench setup: USB-RS485 adapter + Modbus RTU slave(s) and/or BACnet
MS/TP device, known baud/format/address. Wiring: A↔A(+), B↔B(−),
GND common; 120 Ω termination at both bus ends; shield grounded at one
end only; keep stubs short; separate from VFD power cables.

- [ ] **Listen-only** capture (default) on a bus with a master polling:
      frames decode (Modbus RTU slave/FC/registers, MS/TP
      token/Poll/Who-Is/I-Am), CRC verified, bus load % plausible,
      laptop transmits nothing (confirm: no extra frames, master
      unaffected).
- [ ] Silent slave: power off / disconnect one slave → timeout
      grouping + advisor item with exact checks; per-device health 0.
- [ ] CRC errors: introduce a bench fault (remove termination or swap
      A/B on one drop — bench only) → CRC/framing errors counted,
      advisor termination/shielding checks appear. Restore wiring.
- [ ] Exception response: poll an invalid register on the bench
      (active-read) → exception 02 decoded with register-map advice.
- [ ] Active-read (bench): Modbus FC3 polls and MS/TP Who-Is only;
      responses + per-slave timeouts correct at 9600 and one higher
      baud; wrong baud/parity produces framing errors, not garbage
      "devices".
- [ ] Raw hex/ASCII mode on an unknown-protocol device: frames shown
      raw, auto-detect does not mislabel them.
- [ ] Export `.pcapng` opens in Wireshark (LINKTYPE_USER0, comments
      show protocol/summary); re-importing it into BAS NetMap restores
      the frames.

## 5. Health, advisor, retest

- [ ] Health score + IP/Serial subscores move in the right direction
      when faults are introduced/removed; deduction waterfall matches
      the evidence; confidence reflects frame/device/duration counts.
- [ ] Advisor items ordered Critical → Low with evidence; clicking
      jumps to the frame/device; tick-off persists after save/reopen.
- [ ] Retest after fixes re-polls only ticked items and updates health
      from new evidence (never faked).

## 6. Sessions + PDF evidence

- [ ] Save session → `.basnet` in `Documents/BAS NetMap/Sessions/`;
      autosave during scan/capture/watch; kill the app mid-capture →
      session reopens with data up to the last autosave.
- [ ] Reopen offline: LIVE vs OFFLINE labelling clear; compare vs
      previous session shows new/disappeared/changed/IP-changed +
      health delta; trend across sessions correct.
- [ ] PDF evidence: 5 pages (cover+QR, waterfall+topology, inventory,
      bookmarked frames+checklist, timeline+signature), SHA-256 in
      every footer, timezone/UTC offset printed, auto filename
      `YYYYMMDD_HHMM_Session_Area_Engineer_HealthNN_Type_SessionNNN.pdf`.
- [ ] Signature pad (mouse/touch/stylus) + upload image; signer name +
      device-local date/time/timezone stamped; completeness meter
      warns when unsigned, export still possible. No camera-photo
      sign-off (desktop app).
- [ ] Bundle zip contains same-basename `.pdf/.basnet/.pcapng/.csv`
      filed under `Evidence/YYYY/MM/Site/`; CSV opens in Excel with
      the device inventory.
- [ ] Notes/photos: tagged device note + before/after photos appear in
      session + PDF; originals stay in `.basnet`.

## 7. Site test (after bench passes)

- [ ] Permission + safe window agreed; listen-only/read-only first.
- [ ] Real BAS network scan compared against the site point/device
      list; every discrepancy explained (unknown, offline, wrong
      subnet) in the advisor checklist.
- [ ] Long watch capture (≥1 h) for intermittent faults; autosave +
      timeline intact; laptop sleep/power behaviour noted.
- [ ] BeforeFix bundle exported, fixes applied by the engineer,
      AfterFix bundle exported, health delta + compare diff reviewed
      with the customer; Handover baseline session saved.

## Record template (copy per test run)

```text
Date/time (local + UTC offset):
Engineer:
BAS NetMap version / installer (NSIS/MSI/DMG/AppImage/deb):
Laptop OS + version:
Interfaces tested (Ethernet/Wi-Fi/tether/VPN):
Switch (model, managed? SNMP/LLDP result, SPAN used?):
BACnet/IP device (model, firmware, instance):   result:
Modbus TCP device (model, unit):                 result:
Serial adapter (chipset, port name):
RS-485 devices (protocol, baud/format, addresses): result:
Capture driver status shown vs reality:
Imported capture file (packets → frames, errors):
Health before / after:
PDF bundle filename + SHA-256 (footer):
Issues found (severity, section, screenshot/session attached):
Verdict: PASS / PASS WITH NOTES / FAIL
```
