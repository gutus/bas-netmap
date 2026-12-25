import { useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { ADVISOR, DEVICES, FAULTS, FRAMES, type Device, type FaultKey } from "./simulator";
import {
  deviceDetail,
  interfaceLabel,
  type NetInterface,
  type SafeApplyPlan,
  type ScanResult,
  type SimulatorInfo,
} from "./discovery";
import {
  frameTime,
  groupFrames,
  ipFramesFromScan,
  type CaptureStats,
  type DisplayFrame,
  type FrameRecord,
  type SerialPortInfo,
} from "./serial";
import {
  buildEvidence,
  type Analysis,
  type DhcpResult,
  type LiveValue,
  type SnmpResult,
  type SubnetInfo,
} from "./health";
import {
  canvasToRaw,
  fileToB64,
  fileToThumb,
  type BundleResult,
  type CompareResult,
  type Completeness,
  type NoteRecord,
  type SessionData,
  type SessionSummary,
  type Signature,
} from "./session";
import { fileToBase64, type DriverStatus, type ImportResult } from "./capture";

const pad = (n: number) => String(n).padStart(2, "0");
const slug = (s: string) =>
  s.trim().replace(/[^A-Za-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "Session";

function useClock() {
  const [now, setNow] = useState(() => new Date());
  const startRef = useRef(performance.now());
  const [elapsed, setElapsed] = useState(18 * 60 + 32);
  useEffect(() => {
    const t = setInterval(() => {
      setNow(new Date());
      setElapsed(18 * 60 + 32 + Math.floor((performance.now() - startRef.current) / 1000));
    }, 1000);
    return () => clearInterval(t);
  }, []);
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || "Local timezone";
  const off = -now.getTimezoneOffset();
  const sign = off >= 0 ? "+" : "−";
  const ah = Math.floor(Math.abs(off) / 60);
  const am = Math.abs(off) % 60;
  return {
    now,
    date: now.toLocaleDateString(undefined, { weekday: "short", day: "2-digit", month: "short", year: "numeric" }),
    time: now.toLocaleTimeString(undefined, { hour12: false }),
    tzLabel: `${tz} · UTC${sign}${ah}${am ? ":" + pad(am) : ""}`,
    elapsedLabel: `${pad(Math.floor(elapsed / 60))}:${pad(elapsed % 60)}`,
    stamp: `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}_${pad(now.getHours())}${pad(now.getMinutes())}`,
  };
}

export default function App() {
  const clock = useClock();
  const [open, setOpen] = useState(2);
  const [fieldMode, setFieldMode] = useState(false);
  const [notice, setNotice] = useState("Simulator mode — sample data only. Start serial capture for the virtual RS-485 bus, or switch to Real interface for live IP + serial.");
  const [mode, setMode] = useState<"simulator" | "real">("simulator");
  const [interfaces, setInterfaces] = useState<NetInterface[]>([]);
  const [ifaceKey, setIfaceKey] = useState("");
  const [scanResult, setScanResult] = useState<ScanResult | null>(null);
  const [scanning, setScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState("");
  const [timelineLog, setTimelineLog] = useState<string[]>([]);
  const [safePlan, setSafePlan] = useState<SafeApplyPlan | null>(null);
  const [simInfo, setSimInfo] = useState<SimulatorInfo | null>(null);
  const [appInfo, setAppInfo] = useState("");

  // Section 1 state
  const [sessionName, setSessionName] = useState("Tower A AHU Troubleshooting");
  const [area, setArea] = useState("Level 3 Plant Room");
  const [engineer, setEngineer] = useState("Gutus");
  const [eth, setEth] = useState({ iface: "Network interface", profile: "Private", mode: "Static IP", ip: "192.168.1.10", cidr: "/24", gateway: "192.168.1.1", dns: "", scan: "192.168.1.0/24", bacnetPort: "47808" });
  const [ser, setSer] = useState({ port: "simulator", protocol: "Auto-detect", baud: "9600", format: "8N1", range: "1–32", mode: "Listen-only" });
  const [serialPorts, setSerialPorts] = useState<SerialPortInfo[]>([]);
  const [captureRunning, setCaptureRunning] = useState(false);
  const [liveFrames, setLiveFrames] = useState<FrameRecord[]>([]);
  const [serialStats, setSerialStats] = useState<CaptureStats | null>(null);
  const [presets, setPresets] = useState<string[]>([]);
  // Slice 6: optional capture driver + imported passive evidence
  const [driver, setDriver] = useState<DriverStatus | null>(null);
  const [importedFrames, setImportedFrames] = useState<FrameRecord[]>([]);
  const [importName, setImportName] = useState("");
  const [presetName, setPresetName] = useState("");

  // Simulator faults / health
  const [analysis, setAnalysis] = useState<Analysis | null>(null);
  const [loadedHealth, setLoadedHealth] = useState<number | null>(null);
  const [faults, setFaults] = useState<Record<FaultKey, boolean>>({ silentSlave: true, crc: true, vfdException: true, unknown: true });
  const activeFaults = FAULTS.filter((f) => faults[f.key]);
  const health = 100 - activeFaults.reduce((a, f) => a + f.deduction, 0);
  const ipScoreSim = Math.max(0, 87 - activeFaults.filter((f) => f.scope === "ip").reduce((a, f) => a + f.deduction, 0));
  const serScoreLive = serialStats ? serialStats.score : null;
  const displayHealth = loadedHealth ?? (analysis
    ? analysis.health.overall
    : serialStats
      ? Math.round(((scanResult ? scanResult.ip_score : ipScoreSim) + serialStats.score) / 2)
      : scanResult ? scanResult.ip_score : health);
  const displayIpScore = analysis?.health.ip_score ?? (scanResult ? scanResult.ip_score : ipScoreSim);
  const displayHealthLabel = displayHealth >= 85 ? "GOOD" : displayHealth >= 65 ? "FAIR" : displayHealth >= 40 ? "POOR" : "CRITICAL";
  const serScore = analysis?.health.serial_score ?? serScoreLive ?? Math.max(0, 85 - activeFaults.filter((f) => f.scope === "serial").reduce((a, f) => a + f.deduction, 0));

  // Section 2 state
  const [filter, setFilter] = useState("all");
  const [device, setDevice] = useState<Device>(DEVICES[1]);
  const [replay, setReplay] = useState(100);
  const [pingSamples, setPingSamples] = useState<(number | null)[]>([]);
  const [pinging, setPinging] = useState(false);
  const [webMsg, setWebMsg] = useState("");
  const [note, setNote] = useState("");
  const [noteTag, setNoteTag] = useState("Observation");
  const [notes, setNotes] = useState<NoteRecord[]>([]);

  // Section 3 state
  const [frameFilter, setFrameFilter] = useState("all");
  const [followLive, setFollowLive] = useState(true);
  const [selectedFrame, setSelectedFrame] = useState<DisplayFrame | null>(null);
  const [bookmarks, setBookmarks] = useState<Set<string>>(new Set(["f2", "f3", "f5"]));
  const [checked, setChecked] = useState<Set<string>>(() => {
    try {
      const saved = localStorage.getItem("basnet-advisor-checked");
      return saved ? new Set(JSON.parse(saved) as string[]) : new Set(["a5", "a6"]);
    } catch {
      return new Set(["a5", "a6"]);
    }
  });
  useEffect(() => {
    try {
      localStorage.setItem("basnet-advisor-checked", JSON.stringify([...checked]));
    } catch { /* session state only */ }
  }, [checked]);

  // Slice 4 state
  const [resolvedIds, setResolvedIds] = useState<string[]>([]);
  const [retesting, setRetesting] = useState(false);
  const [watchOn, setWatchOn] = useState(false);
  const [watchInterval, setWatchInterval] = useState(30);
  const [watchAlerts, setWatchAlerts] = useState<{ level: string; text: string; time: string }[]>([]);
  const [trend, setTrend] = useState<{ time: string; health: number }[]>([]);
  const [snapshots, setSnapshots] = useState<{ time: string; health: number; ip: number | null; serial: number | null; devices: number; errors: number }[]>([]);
  const watchPrev = useRef<unknown>(null);
  const [liveCfg, setLiveCfg] = useState({ label: "Supply air temp", objectType: "0", instance: "1", unit: "1", address: "100", quantity: "2", dataType: "u16", scale: "0.1", offset: "0", unitLabel: "°C" });
  const [liveValue, setLiveValue] = useState<LiveValue | null>(null);
  const [liveAuto, setLiveAuto] = useState(false);
  const [valueSnapshots, setValueSnapshots] = useState<string[]>([]);
  const [subnetInput, setSubnetInput] = useState("192.168.1.10/24");
  const [subnetInfo, setSubnetInfo] = useState<SubnetInfo | null>(null);
  const [ipToolsResult, setIpToolsResult] = useState<{ duplicates: { ip: string; macs: string[] }[]; free_ips: string[]; note: string } | null>(null);
  const [dhcpResult, setDhcpResult] = useState<DhcpResult | null>(null);
  const [switchIp, setSwitchIp] = useState("192.168.1.2");
  const [snmpCommunity, setSnmpCommunity] = useState("public");
  const [snmpResult, setSnmpResult] = useState<SnmpResult | null>(null);

  // Section 4 state
  const [reportType, setReportType] = useState("BeforeFix");
  const [include, setInclude] = useState<Record<string, boolean>>({ health: true, topology: true, inventory: true, frames: true, checklist: true, notes: true, timeline: true, signoff: true });
  const [signed, setSigned] = useState(false);
  const sigRef = useRef<HTMLCanvasElement>(null);
  const drawing = useRef(false);
  // Slice 5 session/evidence state
  const [sessionNumber, setSessionNumber] = useState(3);
  const [sessionLive, setSessionLive] = useState(true);
  const [autosaveState, setAutosaveState] = useState("autosave ready");
  const [library, setLibrary] = useState<SessionSummary[]>([]);
  const [trendLib, setTrendLib] = useState<{ number: number; health: number }[]>([]);
  const [compareResult, setCompareResult] = useState<CompareResult | null>(null);
  const [bundle, setBundle] = useState<BundleResult | null>(null);
  const [evidenceInfo, setEvidenceInfo] = useState<Completeness | null>(null);
  const [sigStrokes, setSigStrokes] = useState<[number, number][][]>([]);
  const [sigImage, setSigImage] = useState<Signature["image"]>(null);
  const [loadedDevices, setLoadedDevices] = useState<SessionData["devices"] | null>(null);
  const [loadedFrames, setLoadedFrames] = useState<SessionData["frames"] | null>(null);
  const sessionCreated = useRef(Date.now());

  useEffect(() => {
    invoke<{ name: string; version: string; mode: string }>("app_info")
      .then((i) => setAppInfo(`${i.name} v${i.version} · ${i.mode}`))
      .catch(() => setAppInfo("Browser preview — Tauri backend not attached"));
    invoke<NetInterface[]>("list_network_interfaces")
      .then((list) => {
        setInterfaces(list);
        const first = list.find((i) => i.ipv4 && !i.is_loopback) ?? list[0];
        if (first) selectInterface(first, list);
      })
      .catch(() => setInterfaces([]));
    const unlisten = listen<{ stage: string; done: number; total: number; message: string }>(
      "scan-progress",
      (e) => setScanProgress(`${e.payload.message} (${e.payload.done}/${e.payload.total})`),
    );
    invoke<SerialPortInfo[]>("serial_ports").then(setSerialPorts).catch(() => setSerialPorts([]));
    invoke<DriverStatus>("capture_driver_status").then(setDriver).catch(() => setDriver(null));
    const unFrame = listen<FrameRecord>("serial-frame", (e) =>
      setLiveFrames((f) => [...f.slice(-999), e.payload]),
    );
    const unStats = listen<CaptureStats>("serial-stats", (e) => setSerialStats(e.payload));
    return () => {
      unlisten.then((f) => f()).catch(() => {});
      unFrame.then((f) => f()).catch(() => {});
      unStats.then((f) => f()).catch(() => {});
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const selectedIface = interfaces.find((i) => `${i.name}|${i.ipv4 ?? ""}` === ifaceKey);

  function selectInterface(iface: NetInterface, _list?: NetInterface[]) {
    setIfaceKey(`${iface.name}|${iface.ipv4 ?? ""}`);
    setEth((e) => ({
      ...e,
      iface: iface.name,
      ip: iface.ipv4 ?? e.ip,
      cidr: iface.netmask ?? e.cidr,
      gateway: iface.gateway ?? e.gateway,
      scan: iface.cidr ?? e.scan,
    }));
    if (iface.warning) setNotice(iface.warning);
  }

  const logTimeline = (entries: string[]) =>
    setTimelineLog((t) => [...entries.map((e) => `${clock.time} · ${e}`), ...t].slice(0, 30));

  async function refreshSerialPorts() {
    try {
      const list = await invoke<SerialPortInfo[]>("serial_ports");
      setSerialPorts(list);
      setNotice(list.length ? `Serial ports: ${list.map((p) => p.label).join(" · ")}` : "No serial ports detected — plug in a USB-RS485/RS232 adapter, then refresh.");
    } catch {
      setNotice("Serial port enumeration needs the Tauri desktop backend.");
    }
  }

  async function toggleCapture() {
    if (captureRunning) {
      try {
        const stats = await invoke<CaptureStats>("serial_capture_stop");
        setSerialStats(stats);
        setCaptureRunning(false);
        logTimeline([`Serial capture stopped: ${stats.frames} frames, ${stats.errors} errors, bus load ${stats.bus_load_percent}%, serial health ${stats.score}`]);
        setNotice(`Capture stopped — ${stats.frames} frames · ${stats.errors} errors · bus load ${stats.bus_load_percent}% · serial health ${stats.score}. Frames kept for review/export.`);
      } catch (err) {
        setCaptureRunning(false);
        setNotice(`Stop capture: ${String(err)}`);
      }
      return;
    }
    const source = mode === "simulator" ? "simulator" : ser.port;
    if (mode === "real" && source === "simulator") {
      setNotice("Select a real serial port in Section 1 first (refresh ports), or use Simulator mode for the virtual bus.");
      setOpen(1);
      return;
    }
    if (ser.mode === "Active-read" && source !== "simulator") {
      if (!window.confirm(`Active-read will transmit read-only polls (Modbus FC3 / BACnet Who-Is) on ${source}. Listen-only never transmits. Continue?`)) return;
    }
    try {
      setLiveFrames([]);
      setSerialStats(null);
      const stats = await invoke<CaptureStats>("serial_capture_start", {
        config: {
          source,
          protocol: ser.protocol === "Modbus RTU" ? "modbus" : ser.protocol === "BACnet MS/TP" ? "mstp" : ser.protocol === "Raw Hex/ASCII" ? "raw" : "auto",
          baud: Number(ser.baud) || 9600,
          format: ser.format,
          range: ser.range,
          mode: ser.mode === "Active-read" ? "active-read" : "listen-only",
          utc_offset_min: -new Date().getTimezoneOffset(),
          faults: activeFaults.map((f) => f.key),
        },
      });
      setSerialStats(stats);
      setCaptureRunning(true);
      setOpen(3);
      logTimeline([`Serial capture started: ${stats.label}`]);
      setNotice(`Capture running — ${stats.label}. ${ser.mode === "Listen-only" ? "Listen-only: passive, never transmits." : "Active-read: read-only polls only."}`);
    } catch (err) {
      setNotice(`Capture failed: ${String(err)}`);
    }
  }

  async function exportPcapng() {
    try {
      const msg = await invoke<string>("export_pcapng", { filename: baseName });
      logTimeline([msg]);
      setNotice(msg);
    } catch (err) {
      setNotice(`.pcapng export: ${String(err)}`);
    }
  }

  async function importCaptureFile(file: File) {
    try {
      const dataBase64 = await fileToBase64(file);
      const result = await invoke<ImportResult>("import_capture", {
        fileName: file.name,
        dataBase64,
        utcOffsetMin: -new Date().getTimezoneOffset(),
      });
      setImportedFrames(result.frames);
      setImportName(result.file_name);
      setLoadedFrames(null);
      setSessionLive(true);
      logTimeline([result.summary]);
      setNotice(`${result.summary} · link type ${result.link_types.join(", ")} · decoded into the unified timeline (source: import). Bookmark frames as PDF evidence.`);
    } catch (err) {
      setNotice(`Import failed: ${String(err)}`);
    }
  }

  async function startScan() {
    setOpen(2);
    if (scanning) return;
    setScanning(true);
    setScanProgress("Starting scan…");
    try {
      if (mode === "simulator") {
        const info = await invoke<SimulatorInfo>("simulator_start");
        setSimInfo(info);
        const result = await invoke<ScanResult>("scan_network", {
          request: {
            interface_name: "lo (simulator)",
            interface_kind: "loopback",
            scan_range: info.scan_range,
            bacnet_port: info.bacnet_port ?? 47808,
            broadcast: null,
            wifi_signal_dbm: null,
            simulator_modbus_port: info.modbus_port,
            simulator: true,
          },
        });
        setScanResult(result);
        logTimeline(result.timeline);
        setNotice(`Simulator scan complete — loopback virtual BACnet/IP #${info.bacnet_instance} + Modbus TCP found. SIMULATOR, not a real site. IP health ${result.ip_score}.`);
      } else {
        if (!selectedIface) throw new Error("No network interface selected — check Section 1.");
        const result = await invoke<ScanResult>("scan_network", {
          request: {
            interface_name: selectedIface.name,
            interface_kind: selectedIface.kind,
            scan_range: eth.scan,
            bacnet_port: Number(eth.bacnetPort) || 47808,
            broadcast: selectedIface.broadcast,
            wifi_signal_dbm: selectedIface.wifi?.signal_dbm ?? null,
            simulator_modbus_port: null,
            simulator: false,
          },
        });
        setScanResult(result);
        logTimeline(result.timeline);
        setNotice(
          `Real scan complete on ${selectedIface.name}: ${result.devices.length} device(s), IP health ${result.ip_score}. ${result.warnings.join(" ")}`,
        );
      }
    } catch (err) {
      setNotice(
        mode === "simulator"
          ? "Simulator scan needs the Tauri desktop backend (browser preview shows sample topology only)."
          : `Scan failed: ${String(err)}`,
      );
    } finally {
      setScanning(false);
      setScanProgress("");
    }
  }


  // Slice 4: health/advisor analysis from evidence (debounced).
  useEffect(() => {
    const t = setTimeout(() => {
      const evidence = buildEvidence({
        scan: scanResult,
        serial: serialStats,
        frames: liveFrames,
        interfaceKind: mode === "simulator" ? "ethernet" : selectedIface?.kind ?? "ethernet",
        wifiSignal: selectedIface?.wifi?.signal_dbm ?? null,
        laptopIp: mode === "real" ? eth.ip : null,
        gateway: eth.gateway || null,
        scanRange: scanResult?.scan_range ?? eth.scan,
        pingSamples,
        pingDeviceIp: device.ip ?? null,
        resolvedIds,
        simulator: mode === "simulator",
        sampleFaults: !scanResult && !serialStats ? faults : null,
      });
      invoke<Analysis>("analyze_evidence", { evidence })
        .then((a) => {
          setAnalysis(a);
          setTrend((tr) => {
            const point = { time: clock.time, health: a.health.overall };
            return tr.length && tr[tr.length - 1].health === point.health ? tr : [...tr.slice(-29), point];
          });
          setSnapshots((sn) => {
            const snap = {
              time: clock.time,
              health: a.health.overall,
              ip: a.health.ip_score,
              serial: a.health.serial_score,
              devices: a.health.devices_worst_first.length,
              errors: a.health.parameters.crc_errors + a.health.parameters.timeouts + a.health.parameters.exceptions,
            };
            return sn.length && sn[sn.length - 1].health === snap.health && sn[sn.length - 1].devices === snap.devices
              ? sn
              : [...sn.slice(-19), snap];
          });
        })
        .catch(() => setAnalysis(null));
    }, 400);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scanResult, serialStats, liveFrames.length, faults, resolvedIds, pingSamples.length, mode]);

  async function retestChecked() {
    if (!analysis) return;
    const items = analysis.advisor
      .filter((a) => checked.has(a.id))
      .map((a) => ({ id: a.id, retest_kind: a.retest_kind, retest_target: a.retest_target }));
    if (!items.length) {
      setNotice("Tick the fixed advisor items first, then Retest re-polls only those items.");
      return;
    }
    setRetesting(true);
    try {
      const results = await invoke<{ id: string; resolved: boolean; detail: string }[]>(
        "retest_items",
        {
          request: {
            items,
            bacnet_port: mode === "simulator" ? simInfo?.bacnet_port ?? 47808 : Number(eth.bacnetPort) || 47808,
            modbus_port: mode === "simulator" ? simInfo?.modbus_port ?? 502 : 502,
            simulator: mode === "simulator",
            simulator_faults: activeFaults.map((f) => f.key),
          },
        },
      );
      const resolved = results.filter((r) => r.resolved).map((r) => r.id);
      if (resolved.length) setResolvedIds((r) => [...new Set([...r, ...resolved])]);
      logTimeline(results.map((r) => `Retest ${r.id}: ${r.resolved ? "RESOLVED" : "still present"} — ${r.detail}`));
      setNotice(
        `Retest: ${results.map((r) => `${r.id} ${r.resolved ? "✓ resolved" : "✗ " + r.detail}`).join(" · ")}${resolved.length ? " · health updated from retest evidence" : ""}`,
      );
    } catch (err) {
      setNotice(`Retest needs the Tauri desktop backend: ${String(err)}`);
    } finally {
      setRetesting(false);
    }
  }

  // Slice 4 watch mode: periodic rescan + alert evaluation + trend.
  useEffect(() => {
    if (!watchOn) return;
    const tick = async () => {
      await startScan();
    };
    const t = setInterval(tick, Math.max(10, watchInterval) * 1000);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [watchOn, watchInterval, mode, ifaceKey]);

  useEffect(() => {
    if (!analysis) return;
    const snapshot = {
      health: analysis.health.overall,
      devices: analysis.health.devices_worst_first.map((d) => ({
        key: d.key,
        name: d.name,
        health: d.health,
        online: d.health > 0,
      })),
      error_frames:
        analysis.health.parameters.crc_errors +
        analysis.health.parameters.timeouts +
        analysis.health.parameters.exceptions,
    };
    if (watchPrev.current) {
      invoke<{ level: string; text: string }[]>("watch_evaluate", {
        prev: watchPrev.current,
        next: snapshot,
      })
        .then((alerts) => {
          if (alerts.length) {
            setWatchAlerts((a) =>
              [...alerts.map((x) => ({ ...x, time: clock.time })), ...a].slice(0, 20),
            );
            logTimeline(alerts.map((x) => `Watch ${x.level}: ${x.text}`));
          }
        })
        .catch(() => {});
    }
    watchPrev.current = snapshot;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [analysis]);

  async function readLiveValue() {
    const isBacnet = device.protocols.includes("bacnet");
    
    const kind = mode === "simulator" && !scanResult
      ? "simulator"
      : isBacnet
        ? "bacnet"
        : device.zone === "serial"
          ? "modbus-rtu"
          : "modbus-tcp";
    if (kind === "modbus-rtu" && ser.mode !== "Active-read" && mode === "real") {
      if (!window.confirm("Active-read will transmit a read-only Modbus FC3/FC4 poll on the serial bus. Listen-only never transmits. Continue?")) return;
    }
    try {
      const value = await invoke<LiveValue>("read_live_value", {
        request: {
          kind,
          ip: device.ip ?? null,
          port: isBacnet
            ? mode === "simulator" ? simInfo?.bacnet_port ?? 47808 : Number(eth.bacnetPort) || 47808
            : mode === "simulator" ? simInfo?.modbus_port ?? 502 : 502,
          bacnet_object_type: Number(liveCfg.objectType) || 0,
          bacnet_instance: Number(liveCfg.instance) || 1,
          modbus_unit: Number(liveCfg.unit) || 1,
          modbus_function: 3,
          modbus_address: Number(liveCfg.address) || 100,
          modbus_quantity: Number(liveCfg.quantity) || 2,
          data_type: liveCfg.dataType,
          scale: Number(liveCfg.scale) || 1,
          offset: Number(liveCfg.offset) || 0,
          unit: liveCfg.unitLabel,
          label: liveCfg.label,
          serial_port: mode === "simulator" ? "simulator" : ser.port,
          baud: Number(ser.baud) || 9600,
          format: ser.format,
        },
      });
      setLiveValue(value);
      setNotice(`${value.label}: ${value.value} ${value.unit} — ${value.status}`);
    } catch (err) {
      setLiveValue(null);
      setNotice(`Read live values: ${String(err)}`);
    }
  }

  useEffect(() => {
    if (!liveAuto) return;
    const t = setInterval(readLiveValue, 3000);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [liveAuto, device, liveCfg]);

  async function runSubnetCalc() {
    try {
      const info = await invoke<SubnetInfo>("subnet_calculate", {
        input: subnetInput,
        containsIp: eth.ip || null,
      });
      setSubnetInfo(info);
    } catch (err) {
      setNotice(`Subnet calculator: ${String(err)}`);
    }
  }

  async function runIpTools() {
    try {
      const used = scanResult ? scanResult.devices.map((d) => d.ip) : [];
      const entries = scanResult
        ? scanResult.devices.map((d) => ({ ip: d.ip, mac: d.mac }))
        : [];
      const result = await invoke<{ duplicates: { ip: string; macs: string[] }[]; free_ips: string[]; note: string }>(
        "ip_tools",
        {
          request: {
            cidr: eth.scan,
            used,
            reserved: [eth.ip, eth.gateway].filter(Boolean),
            entries,
          },
        },
      );
      setIpToolsResult(result);
      setNotice(
        `IP tools: ${result.duplicates.length} duplicate IP(s) · free suggestions ${result.free_ips.join(", ")}. ${result.note}`,
      );
    } catch (err) {
      setNotice(`IP tools: ${String(err)}`);
    }
  }

  async function runDhcpCheck() {
    try {
      const result = await invoke<DhcpResult>("dhcp_check", { simulator: mode === "simulator" });
      setDhcpResult(result);
      logTimeline([`DHCP check: ${result.note}`]);
      setNotice(`DHCP: ${result.note}`);
    } catch (err) {
      setNotice(`DHCP check: ${String(err)}`);
    }
  }

  async function runSnmp() {
    try {
      const ip = mode === "simulator" ? "127.0.0.1" : switchIp;
      let port = mode === "simulator" ? simInfo?.snmp_port ?? 161 : 161;
      if (mode === "simulator" && !simInfo?.snmp_port) {
        const info = await invoke<SimulatorInfo>("simulator_start");
        setSimInfo(info);
        port = info.snmp_port ?? 161;
      }
      const result = await invoke<SnmpResult>("snmp_probe", {
        ip,
        port,
        community: snmpCommunity,
        simulator: mode === "simulator",
      });
      setSnmpResult(result);
      logTimeline([`SNMP ${ip}: ${result.sys_name ?? "no response"} · ${result.note}`]);
      setNotice(`SNMP ${result.sys_name ?? ip}: ${result.note}`);
    } catch (err) {
      setNotice(`SNMP/LLDP: ${String(err)}`);
    }
  }

  const connectionSettings = (snapshot: boolean) => ({
    interface_name: eth.iface,
    mode: snapshot ? "dhcp" : eth.mode === "DHCP" ? "dhcp" : "static",
    ip: snapshot ? null : eth.ip || null,
    netmask: snapshot ? null : eth.cidr.startsWith("/") ? null : eth.cidr || null,
    gateway: snapshot ? null : eth.gateway || null,
    dns: snapshot ? null : eth.dns || null,
    profile: eth.profile,
  });

  async function safeApply(action: "plan" | "execute" | "restore") {
    try {
      if (action === "restore") {
        const results = await invoke<{ label: string; success: boolean; output: string }[]>("safe_restore");
        logTimeline([`Safe Apply restore: ${results.map((r) => `${r.label} ${r.success ? "OK" : "FAILED"}`).join("; ")}`]);
        setNotice(`Restore finished: ${results.map((r) => `${r.label} ${r.success ? "✓" : "✗ " + r.output}`).join(" · ")}`);
        return;
      }
      if (action === "execute") {
        if (!window.confirm(`Apply connection settings to ${eth.iface}? Previous settings are snapshotted for auto-restore. Admin rights may be required.`)) return;
        const results = await invoke<{ label: string; success: boolean; output: string }[]>(
          "safe_apply_execute",
          { target: connectionSettings(false), snapshot: connectionSettings(true) },
        );
        logTimeline([`Safe Apply executed on ${eth.iface}: ${results.map((r) => `${r.label} ${r.success ? "OK" : "FAILED"}`).join("; ")}`]);
        setNotice(`Apply finished: ${results.map((r) => `${r.label} ${r.success ? "✓" : "✗ " + r.output}`).join(" · ")}. Post-apply tests: link → gateway ping → BACnet Who-Is (Start scan) → Modbus poll. Restore anytime.`);
        return;
      }
      const plan = await invoke<SafeApplyPlan>("safe_apply_plan", {
        target: connectionSettings(false),
        snapshot: connectionSettings(true),
      });
      setSafePlan(plan);
      logTimeline(plan.timeline);
      setNotice(
        plan.conflict_found
          ? `⚠ IP-conflict guard: ${plan.conflict_detail} — apply would be blocked.`
          : `Safe Apply dry-run ready. ${plan.conflict_detail}. ${plan.admin_message}`,
      );
    } catch (err) {
      setNotice(`Safe Apply: ${String(err)}`);
    }
  }

  useEffect(() => {
    if (!pinging || !device.ip) return;
    if (scanResult) {
      let cancelled = false;
      const tick = async () => {
        try {
          const r = await invoke<{ ip: string; ms: number | null }>("ping_device", { ip: device.ip });
          if (!cancelled) setPingSamples((s) => [...s.slice(-29), r.ms]);
        } catch {
          if (!cancelled) setPingSamples((s) => [...s.slice(-29), null]);
        }
      };
      tick();
      const t = setInterval(tick, 1000);
      return () => { cancelled = true; clearInterval(t); };
    }
    const t = setInterval(() => {
      setPingSamples((s) => {
        const lost = Math.random() < (device.pingLoss ?? 0);
        const ms = lost ? null : Math.max(1, Math.round((device.pingBase ?? 10) + (Math.random() - 0.35) * (device.pingSpread ?? 5)));
        return [...s.slice(-29), ms];
      });
    }, 1000);
    return () => clearInterval(t);
  }, [pinging, device, scanResult]);

  const baseName = useMemo(
    () => evidenceInfo?.base_name ?? `${clock.stamp}_${slug(sessionName)}_${slug(area)}_${slug(engineer)}_Health${displayHealth}_${reportType}_Session${String(sessionNumber).padStart(3, "0")}`,
    [clock.stamp, sessionName, area, engineer, displayHealth, reportType, sessionNumber, evidenceInfo],
  );

  const linkIcon = selectedIface?.icon ?? "🌐";
  const scannedDevices: Device[] = scanResult
    ? scanResult.devices.map((d, idx) => {
        const cols = Math.max(1, Math.ceil(Math.sqrt(scanResult.devices.length * 2)));
        const col = idx % cols;
        const row = Math.floor(idx / cols);
        return {
          id: `scan-${d.ip}`,
          name: `${linkIcon} ${d.name}`,
          sub: `${d.ip}${d.bacnet ? ` · BACnet #${d.bacnet.instance}` : ""}${d.modbus ? " · Modbus TCP" : ""}${d.flags.includes("unknown") ? " · UNKNOWN" : ""}${d.flags.includes("duplicate-ip") ? " · DUPLICATE IP" : ""}`,
          health: d.health,
          x: cols === 1 ? 50 : 12 + (col * 76) / Math.max(1, cols - 1),
          y: 18 + row * 16,
          zone: "ip" as const,
          protocols: d.protocols,
          ip: d.ip,
          detail: deviceDetail(d),
          web: d.web_url ? [{ label: d.web_url, url: d.web_url }] : [],
        };
      })
    : [];
  const serialDevices: Device[] = serialStats
    ? serialStats.devices.map((d, idx) => ({
        id: `serial-${d.key}`,
        name: d.silent ? `${d.name} SILENT` : d.name,
        sub: `${d.protocol}${d.silent ? " · no response" : ""}`,
        health: d.health,
        x: serialStats.devices.length === 1 ? 50 : 13 + (idx * 74) / Math.max(1, serialStats.devices.length - 1),
        y: 84,
        zone: "serial" as const,
        protocols: ["serial", d.protocol.includes("MS/TP") ? "mstp" : "modbus"],
        detail: `${d.detail} · serial-only, no IP/web server · ${serialStats.label}`,
        web: [],
      }))
    : [];
  const allDevices: Device[] = loadedDevices
    ? loadedDevices.map((d) => ({
        id: d.key, name: d.name, sub: `${d.ip ?? d.protocol} · ${d.link}`, health: d.health,
        x: d.x, y: d.y, zone: d.zone as "ip" | "serial",
        protocols: [d.zone, d.protocol.toLowerCase().includes("bacnet") ? "bacnet" : "modbus"],
        ip: d.ip ?? undefined, detail: d.detail, web: [],
      }))
    : scanResult || serialStats
    ? [
        ...scannedDevices,
        ...(serialStats
          ? serialDevices
          : mode === "simulator"
            ? DEVICES.filter((d) => d.zone === "serial")
            : []),
        ...(!scanResult && serialStats ? DEVICES.filter((d) => d.zone === "ip") : []),
      ]
    : DEVICES;
  const visibleDevices = allDevices.filter((d) => {
    if (!scanResult && d.fault && !faults[d.fault] && d.id === "unknown") return false;
    if (filter === "all") return true;
    if (filter === "problems") return d.health < 75;
    return d.protocols.includes(filter);
  });

  const ipFrames = scanResult ? ipFramesFromScan(scanResult, -new Date().getTimezoneOffset()) : [];
  const hasLiveFrames = liveFrames.length > 0 || ipFrames.length > 0 || importedFrames.length > 0;
  const sampleDisplay: DisplayFrame[] = FRAMES.filter((f) => !f.fault || faults[f.fault]).map((f) => ({
    id: f.id,
    ts_utc_ms: Date.now(),
    utc_offset_min: -new Date().getTimezoneOffset(),
    source: "simulator",
    protocol: f.proto,
    filter: f.filter,
    summary: f.info,
    error: f.error,
    group_key: f.id,
    decode: f.decode,
    hex: f.hex,
    explain: f.explain,
    count: f.grouped ? Number(f.grouped.match(/×(\d+)/)?.[1] ?? 1) : 1,
    first_ms: Date.now(),
    last_ms: Date.now(),
  }));
  const allDisplayFrames = loadedFrames
    ? groupFrames(loadedFrames.map((f) => ({ ...f, raw: undefined })) as unknown as FrameRecord[])
    : hasLiveFrames ? groupFrames([...ipFrames, ...liveFrames, ...importedFrames]) : sampleDisplay;
  const visibleFrames = allDisplayFrames.filter((f) => {
    if (frameFilter === "all") return true;
    if (frameFilter === "errors") return f.error;
    return f.filter === frameFilter;
  });
  const shownFrame = selectedFrame && visibleFrames.some((f) => f.group_key === selectedFrame.group_key)
    ? visibleFrames.find((f) => f.group_key === selectedFrame.group_key)!
    : visibleFrames[0];

  const advisorItems = analysis
    ? analysis.advisor.map((a) => ({
        id: a.id,
        priority: a.priority.toUpperCase() as "CRITICAL" | "HIGH" | "MEDIUM" | "LOW",
        text: a.title,
        gain: a.gain,
        frameId: a.evidence_kind === "frame" ? a.evidence_ref : undefined as string | undefined,
        checks: a.checks,
        evidence: a.evidence,
        evidenceKind: a.evidence_kind,
        evidenceRef: a.evidence_ref,
      }))
    : [
        ...(serialStats
          ? serialStats.advisor.map((a, i) => ({
              id: `serial-a${i}`,
              priority: a.priority as "CRITICAL" | "HIGH" | "MEDIUM" | "LOW",
              text: a.text,
              gain: a.gain,
              frameId: undefined as string | undefined,
              checks: [] as string[],
              evidence: "",
              evidenceKind: "",
              evidenceRef: "",
            }))
          : []),
        ...(scanResult
          ? scanResult.advisor.map((a, i) => ({
              id: `scan-a${i}`,
              priority: a.priority as "CRITICAL" | "HIGH" | "MEDIUM" | "LOW",
              text: a.text,
              gain: a.gain,
              frameId: undefined as string | undefined,
              checks: [] as string[],
              evidence: "",
              evidenceKind: "",
              evidenceRef: "",
            }))
          : serialStats
            ? []
            : ADVISOR.filter((a) => !a.fault || faults[a.fault]).map((a) => ({
                ...a,
                frameId: a.frameId as string | undefined,
                checks: [] as string[],
                evidence: "",
                evidenceKind: a.frameId ? "frame" : "",
                evidenceRef: a.frameId ?? "",
              }))),
      ];
  const advisorDone = advisorItems.filter((a) => checked.has(a.id)).length;
  const advisorGain = advisorItems.filter((a) => !checked.has(a.id)).reduce((s, a) => s + a.gain, 0);
  const completeness = evidenceInfo?.percent ?? (signed ? 100 : 92);


  // ---------- Slice 5: session data / save / autosave / evidence ----------
  function buildSessionData(): SessionData {
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || "Local timezone";
    const framesSource = loadedFrames ?? (hasLiveFrames ? [...ipFrames, ...liveFrames, ...importedFrames] : sampleDisplay);
    return {
      meta: {
        name: sessionName, area, engineer, number: sessionNumber, report_type: reportType,
        simulator: mode === "simulator", created_utc_ms: sessionCreated.current,
        updated_utc_ms: Date.now(), timezone: tz,
        utc_offset_min: -new Date().getTimezoneOffset(), health: displayHealth,
      },
      settings: { eth, ser, presets, mode, faults },
      devices: allDevices.map((d) => {
        const scan = scanResult?.devices.find((x) => x.ip === d.ip);
        return {
          key: d.id, name: d.name.replace(/^[^A-Za-z0-9]+/, ""), ip: d.ip ?? null,
          mac: scan?.mac ?? null, vendor: scan?.vendor ?? null,
          protocol: d.protocols.join("/"), zone: d.zone, health: d.health,
          detail: d.detail, link: d.health < 40 ? "problem" : scan?.link_evidence?.includes("confirmed") ? "confirmed" : "inferred",
          x: d.x, y: d.y,
        };
      }),
      frames: framesSource.map((f) => ({
        id: f.id, ts_utc_ms: f.ts_utc_ms, utc_offset_min: f.utc_offset_min, source: f.source,
        protocol: f.protocol, filter: f.filter, summary: f.summary, error: f.error,
        group_key: f.group_key, decode: f.decode, hex: f.hex, explain: f.explain,
        bookmarked: bookmarks.has(f.group_key) || ("bookmarked" in f && !!(f as { bookmarked?: boolean }).bookmarked),
      })),
      health: analysis?.health ?? { overall: displayHealth, label: displayHealthLabel, ip_score: displayIpScore, serial_score: serScore, confidence: "sample", deductions: [] },
      health_snapshots: snapshots,
      advisor: advisorItems.map((a) => ({ id: a.id, priority: a.priority, title: a.text, gain: a.gain, checks: a.checks, evidence: a.evidence })),
      advisor_checked: [...checked],
      notes,
      timeline: [...timelineLog].reverse(),
      value_snapshots: valueSnapshots,
      include,
      signature: signed
        ? {
            signer: engineer, signed_utc_ms: Date.now(), timezone: tz,
            utc_offset_min: -new Date().getTimezoneOffset(),
            strokes: sigStrokes, image: sigImage,
          }
        : null,
    };
  }

  async function refreshLibrary() {
    try {
      const [list, trend] = await Promise.all([
        invoke<SessionSummary[]>("session_list"),
        invoke<{ number: number; health: number }[]>("session_trend"),
      ]);
      setLibrary(list);
      setTrendLib(trend);
      return list;
    } catch {
      return [];
    }
  }

  async function saveSessionNow() {
    try {
      const path = await invoke<string>("session_save", { data: buildSessionData() });
      setSessionLive(true);
      setAutosaveState(`saved ${clock.time}`);
      logTimeline([`Session saved: ${path}`]);
      setNotice(`Session #${sessionNumber} saved to ${path} (.basnet SQLite, WAL).`);
      refreshLibrary();
    } catch (err) {
      setNotice(`Save session needs the Tauri desktop backend: ${String(err)}`);
    }
  }

  async function exportEvidence() {
    try {
      const now = new Date();
      const result = await invoke<BundleResult>("evidence_export", {
        request: {
          data: buildSessionData(),
          local_stamp: clock.stamp,
          local_year: String(now.getFullYear()),
          local_month: pad(now.getMonth() + 1),
          local_time_label: `${clock.date} ${clock.time} ${clock.tzLabel}`,
        },
      });
      setBundle(result);
      logTimeline([`Evidence bundle exported: ${result.zip} · SHA-256 ${result.sha256.slice(0, 16)}…`]);
      setNotice(
        `Evidence bundle ${result.completeness}% complete → ${result.directory} (.pdf/.basnet/.pcapng/.csv + zip). SHA-256 ${result.sha256.slice(0, 16)}… ${result.warnings.join(" ")}`,
      );
      refreshLibrary();
    } catch (err) {
      setNotice(`Evidence export needs the Tauri desktop backend: ${String(err)}`);
    }
  }

  async function openSession(path: string) {
    try {
      const data = await invoke<SessionData>("session_open", { path });
      setSessionName(data.meta.name);
      setArea(data.meta.area);
      setEngineer(data.meta.engineer);
      setSessionNumber(data.meta.number);
      setReportType(data.meta.report_type);
      setInclude(data.include);
      setNotes(data.notes);
      setTimelineLog([...data.timeline].reverse());
      setValueSnapshots(data.value_snapshots);
      setChecked(new Set(data.advisor_checked));
      setBookmarks(new Set(data.frames.filter((f) => f.bookmarked).map((f) => f.group_key)));
      setLoadedDevices(data.devices);
      setLoadedFrames(data.frames);
      setLoadedHealth(data.meta.health);
      setAnalysis(null);
      setSessionLive(false);
      if (data.signature) {
        setSigned(true);
        setSigStrokes(data.signature.strokes);
        setSigImage(data.signature.image);
      } else {
        setSigned(false);
        setSigStrokes([]);
        setSigImage(null);
      }
      setNotice(`OFFLINE session #${data.meta.number} reopened from ${path} — health ${data.meta.health}, ${data.devices.length} devices, ${data.frames.length} frames. Start scan/capture to go LIVE again.`);
    } catch (err) {
      setNotice(`Open session: ${String(err)}`);
    }
  }

  async function compareLast() {
    const list = library.length ? library : await refreshLibrary();
    const prev = list.find((x) => x.number !== sessionNumber) ?? list[0];
    if (!prev) {
      setNotice("No saved session to compare yet — Save session first, then compare after the next scan.");
      return;
    }
    try {
      const result = await invoke<CompareResult>("session_compare", {
        oldPath: prev.path,
        current: buildSessionData(),
      });
      setCompareResult(result);
      setNotice(`Compare vs session #${prev.number}: ${result.summary}`);
    } catch (err) {
      setNotice(`Compare: ${String(err)}`);
    }
  }

  async function addNote(photo?: File) {
    if (!note.trim() && !photo) {
      setNotice("Write the note first, or attach a photo.");
      return;
    }
    const rec: NoteRecord = {
      ts_utc_ms: Date.now(),
      utc_offset_min: -new Date().getTimezoneOffset(),
      device: device.name,
      tag: noteTag,
      text: note.trim() || "(photo)",
      photo_name: photo?.name ?? null,
      photo_b64: photo ? await fileToB64(photo) : null,
      photo_thumb: photo ? await fileToThumb(photo).catch(() => null) : null,
    };
    setNotes([...notes, rec]);
    logTimeline([`Note [${rec.tag}] ${rec.device}: ${rec.text}${photo ? ` · photo ${photo.name}` : ""}`]);
    setNote("");
    setNotice(`Note added to timeline + PDF evidence${photo ? ` with photo ${photo.name} (original stored in .basnet)` : ""}.`);
  }

  // Autosave (debounced) during scan/capture/watch/notes — WAL store.
  useEffect(() => {
    if (!sessionLive) return;
    if (!scanResult && !serialStats && !watchOn && notes.length === 0) return;
    const t = setTimeout(() => {
      invoke<string>("session_autosave", { data: buildSessionData() })
        .then(() => setAutosaveState(`autosaved ${clock.time}`))
        .catch(() => setAutosaveState("autosave unavailable (browser preview)"));
    }, 2000);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scanResult, serialStats, liveFrames.length, notes.length, watchOn, checked]);

  // Evidence preview: completeness + filename + hash from backend.
  useEffect(() => {
    const t = setTimeout(() => {
      invoke<Completeness>("evidence_preview", { data: buildSessionData(), localStamp: clock.stamp })
        .then(setEvidenceInfo)
        .catch(() => setEvidenceInfo(null));
    }, 600);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sessionName, area, engineer, reportType, include, signed, notes.length, bookmarks, analysis, sessionNumber]);

  useEffect(() => {
    refreshLibrary();
    invoke<number>("session_next_number")
      .then((n) => { if (n > 3) setSessionNumber(n); })
      .catch(() => {});
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const applyTemplate = (name: string) => {
    if (name === "DHCP") setEth((e) => ({ ...e, mode: "DHCP" }));
    if (name === "Static IP") setEth((e) => ({ ...e, mode: "Static IP" }));
    if (name === "BACnet/IP") setEth((e) => ({ ...e, mode: "Static IP", bacnetPort: "47808" }));
    if (name === "Modbus TCP") setEth((e) => ({ ...e, mode: "Static IP" }));
    if (name === "Modbus RTU") setSer((s) => ({ ...s, protocol: "Modbus RTU", baud: "9600", format: "8N1" }));
    if (name === "BACnet MS/TP") setSer((s) => ({ ...s, protocol: "BACnet MS/TP", baud: "38400", format: "8N1" }));
    if (name === "Raw Hex/ASCII") setSer((s) => ({ ...s, protocol: "Raw Hex/ASCII" }));
    setNotice(`Template applied: ${name} (fills only the relevant fields).`);
  };

  const pingStats = () => {
    const ok = pingSamples.filter((v): v is number => v !== null);
    const lost = pingSamples.length - ok.length;
    return {
      sent: pingSamples.length,
      loss: pingSamples.length ? Math.round((lost / pingSamples.length) * 100) : 0,
      avg: ok.length ? Math.round(ok.reduce((a, b) => a + b, 0) / ok.length) : null,
      jitter: ok.length > 1 ? Math.round(ok.slice(1).reduce((a, v, i) => a + Math.abs(v - ok[i]), 0) / (ok.length - 1)) : null,
      minmax: ok.length ? `${Math.min(...ok)} / ${Math.max(...ok)} ms` : "—",
    };
  };
  const ps = pingStats();

  const sectionHead = (n: number, title: string, sub: string, badge: string) => (
    <button className="secHead" onClick={() => setOpen(open === n ? 0 : n)}>
      <span><b>{n} · {title}</b><br /><span className="small">{sub}</span></span>
      <span className="badge">{badge}</span>
      <span className="chev">{open === n ? "⌃" : "⌄"}</span>
    </button>
  );

  const sigPos = (e: React.PointerEvent) => {
    const c = sigRef.current!;
    const r = c.getBoundingClientRect();
    return { x: ((e.clientX - r.left) * c.width) / r.width, y: ((e.clientY - r.top) * c.height) / r.height };
  };

  return (
    <div className={`app ${fieldMode ? "field" : ""}`}>
      <header className="head">
        <div>
          <div className="brand">BAS <span>NetMap</span> · Unified</div>
          <div className="small">
            {sessionName} · {area} · Engineer {engineer}<br />
            Session #{String(sessionNumber).padStart(3, "0")} · <span className="live">{sessionLive ? "● LIVE SESSION" : "○ OFFLINE (reopened)"}</span> · {autosaveState} · <b>{mode === "simulator" ? "SIMULATOR / SAMPLE DATA" : `REAL INTERFACE${selectedIface ? ` · ${selectedIface.name}` : ""}`}</b>
            {appInfo ? <><br />{appInfo}</> : null}
          </div>
        </div>
        <div className="clock">
          <span className="small">{clock.date}</span>
          <b>{clock.time}</b>
          <span className="small">{clock.tzLabel}</span><br />
          <span className="small">elapsed {clock.elapsedLabel}</span>
        </div>
      </header>

      <div className="chips">
        <button className="btn" onClick={saveSessionNow}>💾 Save session</button>
        <button className="btn primary" disabled={scanning} onClick={startScan}>{scanning ? "⏳ Scanning…" : "▶ Start scan / Rescan"}</button>
        <button className={`btn ${mode === "simulator" ? "on" : ""}`} onClick={() => { setMode("simulator"); setScanResult(null); setNotice("Simulator mode — sample data + loopback virtual devices only."); }}>🧪 Simulator</button>
        <button className={`btn ${mode === "real" ? "on" : ""}`} onClick={() => { setMode("real"); setScanResult(null); setNotice(selectedIface ? `Real interface mode: ${interfaceLabel(selectedIface)}. Start scan probes only the selected interface/range, read-only.` : "Real interface mode — no interface detected yet (desktop app required)."); }}>🌐 Real interface</button>
        <button className={`btn ${captureRunning ? "danger" : ""}`} onClick={toggleCapture}>{captureRunning ? "■ Stop serial capture" : "⏺ Serial capture"}</button>
        <button className={`btn ${watchOn ? "on" : ""}`} onClick={() => { setWatchOn(!watchOn); setNotice(watchOn ? "Watch mode OFF." : `Watch mode ON — rescan every ${watchInterval}s, offline/error-spike alerts + health trend in Section 2.`); }}>👁 Watch mode {watchOn ? "ON" : "OFF"}</button>
        <button className="btn" onClick={() => { setOpen(4); compareLast(); }}>⇄ Compare last session</button>
        <button className={`btn ${fieldMode ? "on" : ""}`} onClick={() => setFieldMode(!fieldMode)}>🤚 Field mode {fieldMode ? "ON" : "OFF"}</button>
        <button className="btn" onClick={() => { setOpen(4); exportEvidence(); }}>📄 Export PDF evidence</button>
      </div>
      <div className="notice">{notice}{scanning && scanProgress ? ` · ${scanProgress}` : ""}</div>
      <div className="small">Locked rule: click one section to expand it, the others close. Capture, watch mode and autosave keep running. Approved features unchanged.</div>

      {/* ---------- Section 1 ---------- */}
      <section className={`sec ${open === 1 ? "open" : ""}`}>
        {sectionHead(1, "Session + Connection Setup", "Identity · technical templates · IP network + serial · Safe Apply", selectedIface ? `✓ ${selectedIface.kind_label}` : "✓ Connected")}
        {open === 1 && (
          <div className="body">
            <div className="grid3">
              <div className="card"><b className="t">Session identity</b>
                <label>Session name<input value={sessionName} onChange={(e) => setSessionName(e.target.value)} /></label>
                <label>Area / location<input value={area} onChange={(e) => setArea(e.target.value)} /></label>
                <label>Engineer<input value={engineer} onChange={(e) => setEngineer(e.target.value)} /></label>
                <div className="small">Flows into PDF cover + filename.<br /><span className="mono">{baseName}.pdf</span></div>
              </div>
              <div className="card"><b className="t">Connection templates</b>
                <div className="small">IP network templates</div>
                <div className="chips">{["DHCP", "Static IP", "BACnet/IP", "Modbus TCP"].map((t) => <button key={t} className="chipBtn" onClick={() => applyTemplate(t)}>{t}</button>)}</div>
                <div className="small">Serial templates</div>
                <div className="chips">{["Modbus RTU", "BACnet MS/TP", "Raw Hex/ASCII"].map((t) => <button key={t} className="chipBtn" onClick={() => applyTemplate(t)}>{t}</button>)}</div>
                <div className="kv"><span>My saved presets</span><b>{presets.length ? presets.join(", ") : "None yet"}</b></div>
                <label>Preset name<input value={presetName} onChange={(e) => setPresetName(e.target.value)} placeholder="My preset name" /></label>
                <button className="btn" onClick={() => { if (presetName.trim()) { setPresets([...presets, presetName.trim()]); setPresetName(""); setNotice("Preset saved into session settings (stored in .basnet on save/autosave)."); } }}>＋ Save current as my preset</button>
                <div className="small">Templates named only by method/protocol. No invented site presets.</div>
              </div>
              <div className="card"><b className="t">Safe Apply + Auto-Restore</b>
                1. Snapshot IP/gateway/DNS/profile<br />2. IP-conflict guard<br />3. Test link → gateway → BACnet Who-Is → Modbus poll<br />4. Auto-restore on session close / one click<br />
                <div className="small">Admin requested once per session when required. Every change → timeline + PDF. Platform layer: Windows netsh/PowerShell · macOS networksetup · Linux nmcli. Test = dry-run plan + IP-conflict guard, nothing changed.</div>
                {safePlan && (
                  <div className="small">
                    <b>Dry-run plan ({safePlan.os})</b><br />
                    {safePlan.conflict_detail}<br />
                    {safePlan.admin_message}<br />
                    Apply: {safePlan.apply_steps.map((x) => x.display).join("  ·  ")}<br />
                    Restore: {safePlan.restore_steps.map((x) => x.display).join("  ·  ")}<br />
                    Post-apply tests: {safePlan.post_apply_tests.join(" → ")}
                  </div>
                )}
                <div className="chips">
                  <button className="chipBtn" onClick={() => safeApply("plan")}>Test connection (dry-run)</button>
                  <button className="chipBtn" onClick={() => safeApply("execute")}>Apply settings</button>
                  <button className="chipBtn" onClick={() => safeApply("restore")}>Restore previous</button>
                </div>
              </div>
            </div>
            <div className="grid">
              <div className="card"><b className="t">IP network setup</b>
                <label>Network interface (auto-detected)
                  <select value={ifaceKey} onChange={(e) => { const f = interfaces.find((i) => `${i.name}|${i.ipv4 ?? ""}` === e.target.value); if (f) selectInterface(f); }}>
                    {interfaces.length === 0 && <option value="">No interface detected — desktop app required</option>}
                    {interfaces.map((i) => (
                      <option key={`${i.name}|${i.ipv4 ?? ""}`} value={`${i.name}|${i.ipv4 ?? ""}`}>{interfaceLabel(i)}</option>
                    ))}
                  </select>
                </label>
                {selectedIface?.warning && <div className="small">⚠ {selectedIface.warning}</div>}
                {selectedIface?.kind === "wifi" && selectedIface.wifi?.unavailable_reason && (
                  <div className="small">Wi-Fi detail unavailable: {selectedIface.wifi.unavailable_reason}</div>
                )}
                <label>Interface / service name<input value={eth.iface} onChange={(e) => setEth({ ...eth, iface: e.target.value })} /></label>
                <div className="kv"><span>Network profile (Windows)</span><b>
                  <button className={`chipBtn ${eth.profile === "Private" ? "on" : ""}`} onClick={() => setEth({ ...eth, profile: "Private" })}>Private</button>{" "}
                  <button className={`chipBtn ${eth.profile === "Public" ? "on" : ""}`} onClick={() => setEth({ ...eth, profile: "Public" })}>Public</button></b></div>
                <div className="small">Private allows discovery/BACnet broadcast on BAS site network. Public blocks discovery for safety.</div>
                <label>Address mode<select value={eth.mode} onChange={(e) => setEth({ ...eth, mode: e.target.value })}><option>Static IP</option><option>DHCP</option></select></label>
                <label>Laptop IP<input value={eth.ip} onChange={(e) => setEth({ ...eth, ip: e.target.value })} /></label>
                <label>Subnet mask / CIDR<input value={eth.cidr} onChange={(e) => setEth({ ...eth, cidr: e.target.value })} /></label>
                <label>Gateway<input value={eth.gateway} onChange={(e) => setEth({ ...eth, gateway: e.target.value })} /></label>
                <label>DNS (optional)<input value={eth.dns} onChange={(e) => setEth({ ...eth, dns: e.target.value })} /></label>
                <label>Scan range<input value={eth.scan} onChange={(e) => setEth({ ...eth, scan: e.target.value })} /></label>
                <label>BACnet/IP UDP port<input value={eth.bacnetPort} onChange={(e) => setEth({ ...eth, bacnetPort: e.target.value })} /></label>
              </div>
              <div className="card"><b className="t">Serial setup</b>
                <label>Adapter / COM port (auto-detected)
                  <select value={mode === "simulator" ? "simulator" : ser.port} onChange={(e) => setSer({ ...ser, port: e.target.value })}>
                    {mode === "simulator" && <option value="simulator">🧪 SIMULATOR virtual serial bus</option>}
                    {mode === "real" && serialPorts.length === 0 && <option value="simulator">No serial port detected — plug adapter + refresh</option>}
                    {serialPorts.map((port) => (
                      <option key={port.name} value={port.name}>{port.label}</option>
                    ))}
                  </select>
                </label>
                <div className="chips">
                  <button className="chipBtn" onClick={refreshSerialPorts}>↻ Refresh ports</button>
                  <button className={`chipBtn ${captureRunning ? "danger" : ""}`} onClick={toggleCapture}>
                    {captureRunning ? "■ Stop capture" : mode === "simulator" ? "▶ Start simulator capture" : "▶ Start capture"}
                  </button>
                </div>
                {serialStats && <div className="small">{serialStats.label} · {serialStats.frames} frames · {serialStats.errors} errors · bus load {serialStats.bus_load_percent}% · serial health {serialStats.score}</div>}
                <label>Protocol<select value={ser.protocol} onChange={(e) => setSer({ ...ser, protocol: e.target.value })}><option>Auto-detect</option><option>Modbus RTU</option><option>BACnet MS/TP</option><option>Raw Hex/ASCII</option></select></label>
                <label>Baud rate<select value={ser.baud} onChange={(e) => setSer({ ...ser, baud: e.target.value })}>{["9600", "19200", "38400", "57600", "115200"].map((b) => <option key={b}>{b}</option>)}</select></label>
                <label>Data / parity / stop<select value={ser.format} onChange={(e) => setSer({ ...ser, format: e.target.value })}><option>8N1</option><option>8E1</option><option>8O1</option></select></label>
                <label>Slave / MAC range<input value={ser.range} onChange={(e) => setSer({ ...ser, range: e.target.value })} /></label>
                <div className="kv"><span>Mode</span><b>
                  <button className={`chipBtn ${ser.mode === "Listen-only" ? "on" : ""}`} onClick={() => setSer({ ...ser, mode: "Listen-only" })}>Listen-only</button>{" "}
                  <button className={`chipBtn ${ser.mode === "Active-read" ? "on" : ""}`} onClick={() => setSer({ ...ser, mode: "Active-read" })}>Active-read</button></b></div>
                <div className="small">Listen-only is the passive default and never transmits. Active-read transmits read-only polls only (Modbus FC3 / BACnet Who-Is) after confirmation — no write functions exist.</div>
              </div>
            </div>
            <div className="grid">
              <div className="card"><b className="t">Passive capture driver (optional)</b>
                {driver ? (
                  <>
                    <div className="kv"><span>{driver.driver_name} · {driver.os}</span><b>{driver.detected ? "✓ Detected" : "○ Not detected"}</b></div>
                    <div className="small">{driver.detail}</div>
                    <div className="small">{driver.passive_note}</div>
                    <div className="small">⚠ {driver.permission_note}</div>
                    {!driver.detected && <div className="small">{driver.install_guide.map((g, i) => <span key={i}>{i + 1}. {g}<br /></span>)}</div>}
                    <div className="chips">
                      <button className="chipBtn" onClick={async () => { try { setDriver(await invoke<DriverStatus>("capture_driver_status")); } catch { setNotice("Driver check needs the desktop app."); } }}>↻ Re-check driver</button>
                      <button className="chipBtn" onClick={async () => { try { setNotice(await invoke<string>("open_web_ui", { url: driver.install_url })); } catch { setNotice(`Official download: ${driver.install_url}`); } }}>⬇ Official {driver.driver_name} download</button>
                      <button className="chipBtn" onClick={() => setOpen(3)}>Import .pcap/.pcapng in Section 3 →</button>
                    </div>
                    <div className="small">Free Npcap is never bundled with BAS NetMap (redistribution needs an OEM license) — install it yourself from the official site.</div>
                  </>
                ) : <div className="small">Driver check runs in the desktop app. Active probes + serial capture work without any capture driver; .pcap/.pcapng import also needs none.</div>}
              </div>
              <div className="card"><b className="t">Hardware bench-test readiness</b>
                <div className="small">
                  Full checklist: <span className="mono">docs/HARDWARE-TEST.md</span> in the repo.<br />
                  1. Laptop (Win/Mac/Linux) + Ethernet & Wi-Fi interfaces detected above<br />
                  2. Managed switch: SNMP community + LLDP for confirmed port mapping; mirror/SPAN port for passive capture<br />
                  3. BACnet/IP controller + Modbus TCP device: read-only discovery + live values<br />
                  4. USB-RS485 adapter: listen-only first (A/B/GND, never transmit on a live bus)<br />
                  5. Record results in the template, export PDF evidence BeforeFix/AfterFix<br />
                  Simulator results are labelled and never claimed as hardware-verified.
                </div>
              </div>
            </div>
            <div className="card"><b className="t">Simulator fault injection</b>
              <div className="small">Toggle faults and watch health, waterfall, topology, frames and advisor react. Simulator only — never mixed with real scan results.</div>
              <div className="chips">
                {FAULTS.map((f) => (
                  <button key={f.key} className={`chipBtn ${faults[f.key] ? "danger" : ""}`} onClick={() => setFaults({ ...faults, [f.key]: !faults[f.key] })}>
                    {faults[f.key] ? "●" : "○"} {f.label} (−{f.deduction})
                  </button>
                ))}
              </div>
            </div>
          </div>
        )}
      </section>

      {/* ---------- Section 2 ---------- */}
      <section className={`sec ${open === 2 ? "open" : ""}`}>
        {sectionHead(2, "Health Index + Topology", "Health/waterfall · visual network map · device buttons · replay", `♥ ${displayHealth} ${displayHealthLabel}`)}
        {open === 2 && (
          <div className="body">
            <div className="chips">
              <button className="chipBtn" disabled={scanning} onClick={startScan}>{scanning ? "⏳ Scanning…" : mode === "simulator" ? "▶ Start simulator scan" : "▶ Start scan"}</button>
              <button className={`chipBtn ${watchOn ? "on" : ""}`} onClick={() => setWatchOn(!watchOn)}>👁 Watch {watchOn ? "ON" : "OFF"}</button>
              <label className="small">every <select value={watchInterval} onChange={(e) => setWatchInterval(Number(e.target.value))}><option value={15}>15s</option><option value={30}>30s</option><option value={60}>60s</option><option value={300}>5m</option></select></label>
              <button className="chipBtn" onClick={() => { setOpen(4); compareLast(); }}>⇄ Compare last session</button>
              <span className="small">{scanResult
                ? `Last scan ${clock.time} · ${scanResult.devices.length} devices · ${scanResult.alive_hosts}/${scanResult.scanned_hosts} alive · ${(scanResult.duration_ms / 1000).toFixed(1)}s · ${scanResult.simulator ? "SIMULATOR loopback" : scanResult.interface_name} · range ${scanResult.scan_range}`
                : `Sample topology · 13 devices · 1,284 frames · simulator (Start scan for ${mode === "simulator" ? "loopback simulator discovery" : "real discovery"})`}</span>
            </div>
            <div className="grid">
              <div className="card"><div className="healthBox">
                <div><div className="score">{displayHealth}</div><b>{displayHealthLabel}</b></div>
                <div className="grow">
                  <b className="t">♥ Communication health index</b>
                  IP Network <b>{displayIpScore}</b><div className="bar"><i style={{ width: `${displayIpScore}%` }} /></div>
                  Serial RS-485 <b>{mode === "real" && scanResult && !serialStats ? "—" : serScore}</b><div className="bar"><i className="amber" style={{ width: `${mode === "real" && scanResult && !serialStats ? 0 : serScore}%` }} /></div>
                  <div className="small">{analysis
                    ? `Confidence ${analysis.health.confidence} (${analysis.health.confidence_percent}%) — frames/devices/duration evidence · ${analysis.health.devices_worst_first.length} devices`
                    : scanResult
                      ? `Confidence ${scanResult.confidence} — ${scanResult.devices.length} IP devices`
                      : "Confidence from evidence volume once analysis runs (desktop backend)."}</div>
                  <div className="small">{analysis?.health.disclaimer ?? "Weighted heuristic index for before/after comparison — not an absolute standard."}</div>
                </div>
              </div></div>
              <div className="card"><b className="t">Why this score? Deduction waterfall</b>
                <div className="kv"><span>Start</span><b>100</b></div>
                {analysis
                  ? analysis.health.deductions.map((d) => (
                      <div className="kv" key={d.id}><span>[{d.scope}] {d.label} <span className="small">({d.evidence})</span></span><b>−{d.points}</b></div>
                    ))
                  : scanResult || serialStats
                    ? [...(scanResult?.deductions ?? []), ...(serialStats?.deductions ?? [])].map((d, i) => (
                        <div className="kv" key={`${d.label}-${i}`}><span>{d.label} <span className="small">({d.evidence})</span></span><b>−{d.points}</b></div>
                      ))
                    : activeFaults.map((f) => <div className="kv" key={f.key}><span>{f.label}</span><b>−{f.deduction}</b></div>)}
                {(analysis
                  ? analysis.health.deductions.length === 0
                  : (scanResult || serialStats)
                    ? (scanResult?.deductions.length ?? 0) + (serialStats?.deductions.length ?? 0) === 0
                    : activeFaults.length === 0) && (
                  <div className="kv"><span>No deductions</span><b>−0</b></div>
                )}
                <div className="kv"><span>Result</span><b>{displayHealth} {displayHealthLabel}</b></div>
              </div>
            </div>
            <div className="card"><b className="t">Health parameters</b>
              <div className="grid">
                <div>
                  <div className="kv"><span>Response speed avg / p95</span><b>{analysis?.health.parameters.avg_latency_ms != null ? `${analysis.health.parameters.avg_latency_ms.toFixed(0)} / ${analysis.health.parameters.p95_latency_ms?.toFixed(0) ?? "—"} ms` : "—"}</b></div>
                  <div className="kv"><span>Jitter / stability</span><b>{analysis?.health.parameters.jitter_ms != null ? `±${analysis.health.parameters.jitter_ms.toFixed(0)} ms` : "—"}</b></div>
                  <div className="kv"><span>Packet / frame loss</span><b>{analysis?.health.parameters.loss_percent != null ? `${analysis.health.parameters.loss_percent.toFixed(1)}%` : "—"}</b></div>
                  <div className="kv"><span>CRC / framing errors</span><b>{analysis ? `${analysis.health.parameters.crc_errors} / ${analysis.health.parameters.framing_errors}` : faults.crc ? 3 : 0}</b></div>
                </div>
                <div>
                  <div className="kv"><span>Timeouts / no response</span><b>{analysis?.health.parameters.timeouts ?? (faults.silentSlave ? 14 : 0)}</b></div>
                  <div className="kv"><span>Exceptions / retries</span><b>{analysis?.health.parameters.exceptions ?? (faults.vfdException ? 5 : 0)}</b></div>
                  <div className="kv"><span>Bus / network load</span><b>{analysis ? `${analysis.health.parameters.bus_load_percent.toFixed(0)}%` : serialStats ? `${serialStats.bus_load_percent}%` : "38%"}</b></div>
                  <div className="kv"><span>Device availability</span><b>{analysis?.health.parameters.availability_percent != null ? `${analysis.health.parameters.availability_percent.toFixed(0)}%` : "—"}</b></div>
                  <div className="kv"><span>Wi-Fi signal</span><b>{analysis?.health.parameters.wifi_signal_dbm != null ? `${analysis.health.parameters.wifi_signal_dbm} dBm` : selectedIface?.wifi?.signal_dbm != null ? `${selectedIface.wifi.signal_dbm} dBm` : "—"}</b></div>
                  <div className="kv"><span>MS/TP token rotation</span><b>{analysis?.health.parameters.token_rotation_ms != null ? `${analysis.health.parameters.token_rotation_ms.toFixed(0)} ms` : "—"}</b></div>
                </div>
              </div>
            </div>
            <div className="grid">
              <div className="card"><b className="t">Per-device health — worst first</b>
                {analysis?.health.devices_worst_first.length
                  ? analysis.health.devices_worst_first.slice(0, 8).map((d) => (
                      <div className="kv" key={`${d.scope}-${d.key}`}><span>{d.name} <span className="small">{d.detail}</span></span><b>♥{d.health}</b></div>
                    ))
                  : <div className="small">Analysis pending (desktop backend).</div>}
              </div>
              <div className="card"><b className="t">👁 Watch mode {watchOn ? `ON · every ${watchInterval}s` : "OFF"} · health trend</b>
                {trend.length > 1 ? (
                  <svg viewBox="0 0 300 60" style={{ width: "100%", height: 60 }}>
                    <polyline fill="none" stroke="#38bdf8" strokeWidth="2"
                      points={trend.map((pt, i) => `${(i * 300) / Math.max(1, trend.length - 1)},${58 - pt.health * 0.55}`).join(" ")} />
                  </svg>
                ) : <div className="small">Trend builds as scans/captures/watch cycles complete.</div>}
                <div className="small">{trend.map((pt) => `${pt.time} ♥${pt.health}`).join(" → ") || "No trend points yet"}</div>
                {watchAlerts.map((a, i) => (
                  <div className="small" key={i}><span className={a.level === "CRITICAL" ? "crit" : a.level === "HIGH" ? "high" : ""}>{a.level}</span> {a.time} · {a.text}</div>
                ))}
                {watchAlerts.length === 0 && <div className="small">No watch alerts. Offline / error-spike / health-drop alerts appear here + timeline.</div>}
              </div>
            </div>
            <div className="chips">
              {[["all", "All"], ["problems", "Problems only"], ["ip", "IP Network"], ["serial", "Serial"], ["bacnet", "BACnet/IP"], ["modbus", "Modbus"]].map(([v, l]) => (
                <button key={v} className={`chipBtn ${filter === v ? "on" : ""}`} onClick={() => setFilter(v)}>{l}</button>
              ))}
            </div>
            <div className="map">
              <div className="zone zoneEth"><span>IP NETWORK{scanResult ? ` · ${scanResult.scan_range}` : ""} · BACnet/IP + Modbus TCP {selectedIface ? `· ${selectedIface.icon} ${selectedIface.kind_label}` : ""}</span></div>
              <div className="zone zoneSer"><span>RS-485 SERIAL BUS · {ser.protocol} · {ser.baud} {ser.format} · {ser.mode.toUpperCase()}{serialStats ? ` · load ${serialStats.bus_load_percent}%` : ""}</span></div>
              <svg className="links" viewBox="0 0 1000 360" preserveAspectRatio="none">
                <line x1="500" y1="105" x2="170" y2="105" stroke="#38bdf8" strokeWidth="3" />
                <line x1="500" y1="105" x2="830" y2="105" stroke="#38bdf8" strokeWidth="3" />
                <line x1="500" y1="105" x2="500" y2="187" stroke="#38bdf8" strokeWidth="3" strokeDasharray="7 7" opacity=".65" />
                {faults.unknown && <line x1="500" y1="187" x2="830" y2="187" stroke="#ef4444" strokeWidth="3" strokeDasharray="7 7" />}
                <line x1="130" y1="302" x2="870" y2="302" stroke="#f59e0b" strokeWidth="4" />
              </svg>
              {visibleDevices.map((d) => (
                <button key={d.id} className={`node ${d.health < 40 ? "bad" : d.health < 75 ? "warn" : ""} ${device.id === d.id ? "sel" : ""}`}
                  style={{ left: `${d.x}%`, top: `${d.y}%` }}
                  onClick={() => { setDevice(d); setPingSamples([]); setPinging(false); setWebMsg(""); }}>
                  <b>{d.name} · ♥{d.health}</b>{d.sub}
                </button>
              ))}
            </div>
            <div className="small">Solid = SNMP-confirmed cabling · faded dashed = inferred · red dashed = problem · health colour + score on every device · link-type icon per device. Click a device. {scanResult ? (scanResult.simulator ? "Simulator loopback topology + serial sample zone." : "Discovered topology — links inferred until SNMP/LLDP confirms ports.") : "Simulator sample topology."}</div>
            {scanResult && scanResult.warnings.length > 0 && <div className="small">⚠ {scanResult.warnings.join(" ")}</div>}
            {simInfo && mode === "simulator" && <div className="small">Loopback simulator running: BACnet/IP UDP {simInfo.bacnet_port} · Modbus TCP {simInfo.modbus_port} · instance {simInfo.bacnet_instance} — {simInfo.label}</div>}
            {mode === "real" && !serialStats && <div className="small">RS-485 zone empty — select a serial port in Section 1 and Start capture (listen-only default, never transmits).</div>}
            <div className="grid">
              <div className="card"><b className="t">{device.name} · health {device.health}</b>
                {device.detail}
                <div className="small">Link evidence shown as confirmed vs inferred. Per-device health included.</div>
                <div className="chips">
                  <button className="chipBtn" disabled={!device.ip} title={device.ip ? "" : "Serial-only device has no IP to ping"} onClick={() => { setPinging(!pinging); if (!pinging) setPingSamples([]); }}>
                    📶 {pinging ? "Stop ping" : "Ping"}
                  </button>
                  <button className="chipBtn" disabled={!device.web?.length} title={device.web?.length ? "" : "No web service / serial-only"} onClick={async () => {
                    const url = device.web![0].url;
                    if (scanResult) {
                      try {
                        const msg = await invoke<string>("open_web_ui", { url });
                        setWebMsg(`${msg}. Login stays in the browser; NetMap never saves credentials.`);
                        logTimeline([`Opened web UI ${url} for ${device.name}`]);
                      } catch (err) {
                        setWebMsg(`Could not open ${url}: ${String(err)}`);
                      }
                    } else {
                      setWebMsg(`Simulator: would open ${url} in the default browser. Login stays in the browser; NetMap never saves credentials. Timeline event logged.`);
                    }
                  }}>
                    🌐 Open web UI
                  </button>
                  <button className="chipBtn" onClick={readLiveValue}>📖 Read live values</button>
                  <button className={`chipBtn ${liveAuto ? "on" : ""}`} onClick={() => setLiveAuto(!liveAuto)}>↻ Auto-refresh {liveAuto ? "ON" : "OFF"}</button>
                </div>
                {!device.ip && <div className="small">Ping disabled: serial-only device, no IP. Open web UI disabled: no web server.</div>}
                {device.ip && (
                  <div className="small">
                    Ping {device.name} ({device.ip}) every 1s · sent {ps.sent} · loss {ps.loss}% · avg {ps.avg ?? "—"} ms · jitter {ps.jitter ?? "—"} ms · min/max {ps.minmax}
                    {ps.sent > 3 && ps.loss > 20 ? " · Verdict: Unstable — check cable / switch port / IP conflict" : ps.sent > 3 ? " · Verdict: Stable" : ""}
                    <br />ICMP blocked but BACnet answering shows a firewall note, not false offline.
                  </div>
                )}
                {webMsg && <div className="small">{webMsg}</div>}
                <div className="small">
                  <b>Live value config (read-only):</b> BACnet object type/instance present-value · Modbus unit/address/quantity, scaling + units.
                </div>
                <div className="grid">
                  <label>Label<input value={liveCfg.label} onChange={(e) => setLiveCfg({ ...liveCfg, label: e.target.value })} /></label>
                  <label>BACnet object type / instance
                    <span style={{ display: "flex", gap: 6 }}>
                      <input value={liveCfg.objectType} onChange={(e) => setLiveCfg({ ...liveCfg, objectType: e.target.value })} />
                      <input value={liveCfg.instance} onChange={(e) => setLiveCfg({ ...liveCfg, instance: e.target.value })} />
                    </span>
                  </label>
                  <label>Modbus unit / address / qty
                    <span style={{ display: "flex", gap: 6 }}>
                      <input value={liveCfg.unit} onChange={(e) => setLiveCfg({ ...liveCfg, unit: e.target.value })} />
                      <input value={liveCfg.address} onChange={(e) => setLiveCfg({ ...liveCfg, address: e.target.value })} />
                      <input value={liveCfg.quantity} onChange={(e) => setLiveCfg({ ...liveCfg, quantity: e.target.value })} />
                    </span>
                  </label>
                  <label>Data type / scale / offset / unit
                    <span style={{ display: "flex", gap: 6 }}>
                      <select value={liveCfg.dataType} onChange={(e) => setLiveCfg({ ...liveCfg, dataType: e.target.value })}>
                        <option>u16</option><option>i16</option><option>u32</option><option>i32</option><option>f32</option>
                      </select>
                      <input value={liveCfg.scale} onChange={(e) => setLiveCfg({ ...liveCfg, scale: e.target.value })} />
                      <input value={liveCfg.offset} onChange={(e) => setLiveCfg({ ...liveCfg, offset: e.target.value })} />
                      <input value={liveCfg.unitLabel} onChange={(e) => setLiveCfg({ ...liveCfg, unitLabel: e.target.value })} />
                    </span>
                  </label>
                </div>
                {liveValue && (
                  <div className="small">
                    <b>{liveValue.label}: {liveValue.value} {liveValue.unit}</b> · {liveValue.status} · raw {liveValue.raw}
                    <br />
                    <button className="linkBtn" onClick={() => {
                      const snap = `${clock.time} · ${device.name} · ${liveValue.label} = ${liveValue.value} ${liveValue.unit}${liveValue.simulator ? " (SIM)" : ""}`;
                      setValueSnapshots((v) => [snap, ...v].slice(0, 10));
                      logTimeline([`Value snapshot: ${snap}`]);
                    }}>📌 Snapshot value for PDF evidence</button>
                  </div>
                )}
                {valueSnapshots.map((v, i) => <div className="small" key={i}>📌 {v}</div>)}
                <label>📝 Add note/photo — tag
                  <select value={noteTag} onChange={(e) => setNoteTag(e.target.value)}>
                    <option>Observation</option><option>Fault found</option><option>Fixed</option><option>Follow-up</option>
                  </select>
                </label>
                <label>Note<input value={note} onChange={(e) => setNote(e.target.value)} placeholder="Note for this device…" /></label>
                <div className="chips">
                  <button className="chipBtn" onClick={() => addNote()}>Add note to timeline</button>
                  <label className="chipBtn fileBtn">📷 Attach before/after photo<input type="file" accept="image/*" hidden onChange={(e) => { const f = e.target.files?.[0]; if (f) addNote(f); }} /></label>
                </div>
                {notes.map((n, i) => <div className="small" key={i}>{new Date(n.ts_utc_ms).toLocaleTimeString(undefined, { hour12: false })} · [{n.tag}] {n.device} · {n.text}{n.photo_name ? ` · 📷 ${n.photo_name}` : ""}</div>)}
              </div>
              <div className="card"><b className="t">Device actions</b>
                <b>Ping:</b> continuous latency/loss/jitter/min-avg-max; feeds health + timeline.<br />
                <b>Open web UI:</b> detected 80/443 in browser; no saved credentials; greyed out serial-only.<br />
                <b>Read live values:</b> strictly read-only BACnet/Modbus, snapshot to PDF.<br />
                <b>Add note/photo:</b> tagged timestamped note + before/after photos to timeline/PDF.
                <div className="chips">
                  <button className="chipBtn" onClick={runIpTools}>IP tools</button>
                  <button className="chipBtn" onClick={runDhcpCheck}>Rogue DHCP check</button>
                  <button className="chipBtn" onClick={runSnmp}>Switch SNMP/LLDP</button>
                  <button className={`chipBtn ${watchOn ? "on" : ""}`} onClick={() => setWatchOn(!watchOn)}>Watch alerts {watchOn ? "ON" : "OFF"}</button>
                </div>
              </div>
            </div>
            <div className="card"><b className="t">🧰 IP tools + switch SNMP/LLDP (read-only)</b>
              <div className="grid">
                <div>
                  <label>Subnet calculator (IP/prefix or IP/mask)<input value={subnetInput} onChange={(e) => setSubnetInput(e.target.value)} /></label>
                  <button className="chipBtn" onClick={runSubnetCalc}>Calculate subnet</button>
                  {subnetInfo && (
                    <div className="small">
                      {subnetInfo.cidr} · network {subnetInfo.network} · broadcast {subnetInfo.broadcast}<br />
                      mask {subnetInfo.netmask} · wildcard {subnetInfo.wildcard} · hosts {subnetInfo.first_host}–{subnetInfo.last_host} ({subnetInfo.host_count})<br />
                      {subnetInfo.is_private ? "Private" : "Public"} range{subnetInfo.contains != null ? ` · laptop ${eth.ip} ${subnetInfo.contains ? "inside" : "OUTSIDE"} this subnet` : ""}
                    </div>
                  )}
                  {ipToolsResult && (
                    <div className="small">
                      Duplicates: {ipToolsResult.duplicates.length
                        ? ipToolsResult.duplicates.map((d) => `${d.ip} (${d.macs.join(" / ")})`).join("; ")
                        : "none in current scan"}<br />
                      Free-IP suggestions: {ipToolsResult.free_ips.join(", ") || "none"}<br />
                      {ipToolsResult.note}
                    </div>
                  )}
                  {dhcpResult && (
                    <div className="small">
                      DHCP{dhcpResult.simulator ? " (SIMULATOR)" : ""}: {dhcpResult.offers.length
                        ? dhcpResult.offers.map((o) => `server ${o.server_ip} offers ${o.offered_ip}${o.router ? ` gw ${o.router}` : ""}${o.lease_s ? ` lease ${o.lease_s}s` : ""}`).join("; ")
                        : "no offers"}<br />
                      {dhcpResult.rogue_suspected ? "⚠ ROGUE SUSPECTED — " : ""}{dhcpResult.note}
                    </div>
                  )}
                </div>
                <div>
                  <label>Switch IP<input value={switchIp} onChange={(e) => setSwitchIp(e.target.value)} /></label>
                  <label>SNMP read community<input value={snmpCommunity} onChange={(e) => setSnmpCommunity(e.target.value)} /></label>
                  <button className="chipBtn" onClick={runSnmp}>Probe SNMP/LLDP{mode === "simulator" ? " (simulator switch)" : ""}</button>
                  {snmpResult && (
                    <div className="small">
                      {snmpResult.sys_name ?? snmpResult.ip}{snmpResult.simulator ? " (SIMULATOR)" : ""}<br />
                      {snmpResult.sys_descr ?? ""}<br />
                      Interfaces: {snmpResult.interfaces.join(", ") || "—"}<br />
                      LLDP neighbors: {snmpResult.lldp_neighbors.join(", ") || "none reported"}<br />
                      {snmpResult.confirmed_links.map((l, i) => <span key={i}>🔗 {l}<br /></span>)}
                      {snmpResult.note}
                    </div>
                  )}
                  <div className="small">SNMP v2c read-only (sysName/sysDescr/ifTable/LLDP-MIB). Confirmed links upgrade from inferred to solid; unmanaged switches stay inferred.</div>
                </div>
              </div>
            </div>
            <div className="card"><b className="t">⏱ Session replay timeline</b>
              <input type="range" min={0} max={100} value={replay} onChange={(e) => setReplay(Number(e.target.value))} />
              <div className="small">
                {snapshots.length
                  ? (() => {
                      const idx = Math.min(snapshots.length - 1, Math.floor((replay / 100) * snapshots.length));
                      const snap = snapshots[idx];
                      return `Replay ${snap.time} — health ♥${snap.health} · IP ${snap.ip ?? "—"} · Serial ${snap.serial ?? "—"} · ${snap.devices} devices · ${snap.errors} errors (${idx + 1}/${snapshots.length} snapshots this session; snapshots persisted in .basnet session)`;
                    })()
                  : `Replay at ${replay}% — snapshots record on each scan/capture/watch cycle this session.`}
              </div>
            </div>
          </div>
        )}
      </section>

      {/* ---------- Section 3 ---------- */}
      <section className={`sec ${open === 3 ? "open" : ""}`}>
        {sectionHead(3, "Capture Frames + Troubleshooter Advisor", "Unified IP + serial timeline · grouped errors · decode · checklist", captureRunning ? `● LIVE · ${serialStats?.errors ?? 0} errors` : `${visibleFrames.filter((f) => f.error).length} errors`)}
        {open === 3 && (
          <div className="body">
            <div className="chips">
              <button className={`chipBtn ${captureRunning ? "danger" : ""}`} onClick={toggleCapture}>{captureRunning ? "■ Stop capture" : "▶ Start capture"}</button>
              {[["all", "All"], ["errors", "Errors only"], ["bacnet", "BACnet/IP"], ["modbus", "Modbus RTU"], ["mstp", "BACnet MS/TP"], ["unknown", "Unknown"]].map(([v, l]) => (
                <button key={v} className={`chipBtn ${frameFilter === v ? "on" : ""}`} onClick={() => setFrameFilter(v)}>{l}</button>
              ))}
              <button className={`chipBtn ${followLive ? "on" : ""}`} onClick={() => setFollowLive(!followLive)}>Follow live {followLive ? "●" : "○"}</button>
              <button className="chipBtn" onClick={exportPcapng}>Export .pcapng</button>
              <label className="chipBtn" style={{ cursor: "pointer" }}>
                ⬆ Import .pcap/.pcapng
                <input type="file" accept=".pcap,.pcapng,.cap" style={{ display: "none" }} onChange={(e) => { const f = e.target.files?.[0]; if (f) importCaptureFile(f); e.target.value = ""; }} />
              </label>
              {importedFrames.length > 0 && <button className="chipBtn" onClick={() => { setImportedFrames([]); setImportName(""); setNotice("Imported frames cleared from the timeline."); }}>✕ Clear import ({importName})</button>}
            </div>
            <div className="small">
              {hasLiveFrames
                ? `${liveFrames.length + ipFrames.length + importedFrames.length} frames (${liveFrames.length} serial · ${ipFrames.length} IP discovery · ${importedFrames.length} imported${importName ? ` from ${importName}` : ""}) · ${visibleFrames.filter((f) => f.error).length} error groups shown · bus load ${serialStats?.bus_load_percent ?? 0}% · ★ ${bookmarks.size} bookmarked · repeated errors grouped with count + first/last · ${serialStats?.label ?? "IP discovery frames"}`
                : `Sample frames · ★ ${bookmarks.size} bookmarked · repeated errors grouped · Start capture for live ${mode === "simulator" ? "virtual bus" : "serial"} frames`}
              {captureRunning && !followLive ? " · follow-live OFF (new frames still captured)" : ""}
            </div>
            <div className="small">
              Passive evidence: {driver ? `${driver.driver_name} ${driver.detected ? "✓ detected" : "○ not detected"} — live passive capture is not in this build; capture with Wireshark/tcpdump (mirror/SPAN for other devices) and Import .pcap/.pcapng here. Import needs no driver.` : "import a Wireshark/tcpdump .pcap/.pcapng — decoded (ARP/BACnet/IP/Modbus TCP) into this timeline, no driver needed."}
            </div>
            <div className="card">
              {visibleFrames.length === 0 && <div className="small">No frames match this filter yet.</div>}
              {visibleFrames.map((f) => (
                <div className={`frame ${shownFrame?.group_key === f.group_key ? "selFrame" : ""}`} key={f.group_key} onClick={() => setSelectedFrame(f)}>
                  <span>{frameTime(f.last_ms)}</span>
                  <span>
                    <span className={f.error ? "err" : "ok"}>{f.protocol}</span> {f.summary}
                    {f.count > 1 ? ` · ×${f.count} · first ${frameTime(f.first_ms)} · last ${frameTime(f.last_ms)}` : ""}
                    {f.source === "simulator" ? " · SIM" : ""}
                  </span>
                  <button className="star" title="Bookmark as PDF evidence" onClick={(e) => { e.stopPropagation(); const b = new Set(bookmarks); b.has(f.group_key) ? b.delete(f.group_key) : b.add(f.group_key); setBookmarks(b); }}>
                    {bookmarks.has(f.group_key) ? "★" : "☆"}
                  </button>
                </div>
              ))}
              {shownFrame && (
                <div className="small">
                  <b>Decode:</b> {shownFrame.decode}
                  {shownFrame.count > 1 ? ` · grouped ×${shownFrame.count}, first ${frameTime(shownFrame.first_ms)}, last ${frameTime(shownFrame.last_ms)}` : ""}
                  <br /><span className="mono">Raw hex: {shownFrame.hex}</span>
                  <br /><b>Explain this frame:</b> {shownFrame.explain}
                  <br />Captured {new Date(shownFrame.ts_utc_ms).toISOString()} UTC · offset {shownFrame.utc_offset_min >= 0 ? "+" : ""}{shownFrame.utc_offset_min} min · source {shownFrame.source}
                </div>
              )}
            </div>
            <div className="card"><b className="t">Troubleshooter advisor checklist · progress {advisorDone}/{advisorItems.length} · estimated health gain +{advisorGain}</b>
              {advisorItems.map((a) => (
                <label className="check" key={a.id}>
                  <input type="checkbox" checked={checked.has(a.id)} onChange={() => { const c = new Set(checked); c.has(a.id) ? c.delete(a.id) : c.add(a.id); setChecked(c); }} />
                  <span>
                    <span className={a.priority === "CRITICAL" ? "crit" : a.priority === "HIGH" ? "high" : ""}>{a.priority}</span> {a.text} <span className="small">(+{a.gain} health){a.evidence ? ` · evidence: ${a.evidence}` : ""}</span>
                    {a.checks.length > 0 && (
                      <ol className="small" style={{ margin: "4px 0 4px 16px", padding: 0 }}>
                        {a.checks.map((c, i) => <li key={i}>{c}</li>)}
                      </ol>
                    )}
                    {a.frameId && <button className="linkBtn" onClick={(e) => { e.preventDefault(); const f = allDisplayFrames.find((x) => x.group_key === a.frameId || x.group_key.includes(a.frameId!.replace("rtu-", ""))); if (f) { setFrameFilter("all"); setSelectedFrame(f); setNotice(`Evidence frame #${f.id}: ${f.summary}`); } else setNotice(`Evidence: ${a.evidence}`); }}>→ jump to evidence frame ★</button>}
                    {a.evidenceKind === "device" && <button className="linkBtn" onClick={(e) => { e.preventDefault(); const target = allDevices.find((d) => d.id === a.evidenceRef || d.ip === a.evidenceRef); if (target) { setDevice(target); setOpen(2); setNotice(`Evidence device: ${target.name}`); } else setNotice(`Evidence: ${a.evidence}`); }}>→ jump to evidence device</button>}
                  </span>
                </label>
              ))}
              {timelineLog.length > 0 && (
                <div className="small"><b>Session timeline</b><br />{timelineLog.slice(0, 8).map((t, i) => <span key={i}>{t}<br /></span>)}</div>
              )}
              <div className="chips">
                <button className="chipBtn" disabled={retesting} onClick={retestChecked}>{retesting ? "Retesting…" : "↻ Retest after fixes (ticked only)"}</button>
                <button className="chipBtn" onClick={() => setOpen(4)}>Continue to PDF evidence →</button>
              </div>
              <div className="small">Tick fixed items (persisted in session state), then Retest re-polls only those items and updates health from evidence. Clicking evidence jumps to its frame/device.{resolvedIds.length ? ` Resolved by retest: ${resolvedIds.join(", ")}` : ""}</div>
            </div>
          </div>
        )}
      </section>

      {/* ---------- Section 4 ---------- */}
      <section className={`sec ${open === 4 ? "open" : ""}`}>
        {sectionHead(4, "PDF Evidence + Sessions", "PDF preview · auto filename · signature · bundle · library", "📄 Ready")}
        {open === 4 && (
          <div className="body">
            <div className="pages">
              <div className="page"><b>1 · Cover</b>Health {displayHealth} {displayHealthLabel}<br />Executive summary<br />{clock.tzLabel}<br />QR hash verify</div>
              <div className="page"><b>2 · Health</b>Deduction waterfall<br />Topology diagram<br />IP Network + RS-485</div>
              <div className="page"><b>3 · Inventory</b>{allDevices.length} devices<br />IP/MAC/vendor<br />Protocol/model</div>
              <div className="page"><b>4 · Evidence</b>Bookmarked frames ★{bookmarks.size}<br />Advisor checklist<br />{advisorDone}/{advisorItems.length} completed</div>
              <div className="page"><b>5 · Sign-off</b>Auto timeline<br />Engineer signature {signed ? "✓" : "(missing)"}<br />SHA-256 footer</div>
            </div>
            <div className="grid">
              <div className="card"><b className="t">Report + auto filename</b>
                <div className="chips">
                  {["BeforeFix", "AfterFix", "Handover", "Incident", "RoutineCheck"].map((r) => (
                    <button key={r} className={`chipBtn ${reportType === r ? "on" : ""}`} onClick={() => setReportType(r)}>{r}</button>
                  ))}
                </div>
                <div className="mono">{baseName}.pdf / .basnet / .pcapng / .csv</div>
                <div className="small">Same base name bundle · filed Evidence/YYYY/MM/Site/ · export one zip<br />SHA-256 in every PDF footer · QR verifies offline{evidenceInfo ? <><br />SHA-256 {evidenceInfo.sha256.slice(0, 24)}…</> : null}</div>
                <b className="t">Include in PDF</b>
                <div className="chips">
                  {Object.keys(include).map((k) => (
                    <button key={k} className={`chipBtn ${include[k] ? "on" : ""}`} onClick={() => setInclude({ ...include, [k]: !include[k] })}>
                      {include[k] ? "☑" : "☐"} {k}
                    </button>
                  ))}
                </div>
                <div className="kv"><span>Evidence completeness</span><b>{completeness}%{evidenceInfo && evidenceInfo.missing.length ? ` — missing: ${evidenceInfo.missing.join(", ")}` : " — ready"}</b></div>
                <div className="bar"><i className={completeness >= 100 ? "greenBar" : "amber"} style={{ width: `${completeness}%` }} /></div>
                <div className="chips">
                  <button className="btn primary" onClick={exportEvidence}>Export evidence bundle</button>
                  <button className="btn" onClick={saveSessionNow}>💾 Save session</button>
                </div>
                {bundle && <div className="small">Bundle → {bundle.directory}<br />{bundle.base_name}.pdf/.basnet/.pcapng/.csv + .zip<br />SHA-256 {bundle.sha256.slice(0, 24)}… {bundle.warnings.join(" ")}</div>}
              </div>
              <div className="card"><b className="t">Engineer sign-off — signature only</b>
                <canvas ref={sigRef} className="sig" width={640} height={220}
                  onPointerDown={(e) => { drawing.current = true; const c = sigRef.current!; const ctx = c.getContext("2d")!; ctx.lineWidth = 4; ctx.lineCap = "round"; ctx.strokeStyle = "#0f172a"; const p = sigPos(e); ctx.beginPath(); ctx.moveTo(p.x, p.y); c.setPointerCapture(e.pointerId); setSigStrokes((st) => [...st, [[p.x / c.width, p.y / c.height]]]); }}
                  onPointerMove={(e) => { if (!drawing.current) return; const c = sigRef.current!; const ctx = c.getContext("2d")!; const p = sigPos(e); ctx.lineTo(p.x, p.y); ctx.stroke(); setSigned(true); setSigStrokes((st) => { const copy = st.map((x) => [...x]); if (copy.length) copy[copy.length - 1].push([p.x / c.width, p.y / c.height]); return copy; }); }}
                  onPointerUp={() => { drawing.current = false; }} />
                <div className="chips">
                  <button className="chipBtn" onClick={() => { const c = sigRef.current!; c.getContext("2d")!.clearRect(0, 0, c.width, c.height); setSigned(false); setSigStrokes([]); setSigImage(null); }}>Clear / redo</button>
                  <label className="chipBtn fileBtn">Upload signature image<input type="file" accept="image/*" hidden onChange={(e) => { const f = e.target.files?.[0]; if (!f) return; const img = new Image(); img.onload = () => { const c = sigRef.current!; const ctx = c.getContext("2d")!; ctx.fillStyle = "#ffffff"; ctx.fillRect(0, 0, c.width, c.height); ctx.drawImage(img, 0, 0, c.width, c.height); setSigImage(canvasToRaw(c)); setSigStrokes([]); setSigned(true); URL.revokeObjectURL(img.src); }; img.src = URL.createObjectURL(f); }} /></label>
                </div>
                <div className="small">Draw with mouse, touch, or stylus. No camera-photo sign-off — desktop application.<br />
                  Signer: {engineer} · {clock.date} {clock.time} {clock.tzLabel}.<br />
                  Signature → PDF page 5 + stored in .basnet. Export still possible unsigned, with warning.</div>
              </div>
            </div>
            <div className="card"><b className="t">Session library</b>
              <div className="kv"><span>Session #{String(sessionNumber).padStart(3, "0")} · {sessionName} · {sessionLive ? "LIVE" : "OFFLINE"}</span><b>♥{displayHealth} · {autosaveState}</b></div>
              {library.length === 0 && <div className="small">No saved sessions yet — Save session or start scan/capture (autosave) to create the library in Documents/BAS NetMap/Sessions.</div>}
              {library.map((x) => (
                <div className="kv" key={x.path}>
                  <span>Session #{String(x.number).padStart(3, "0")} · {x.name} · {x.simulator ? "SIMULATOR" : "REAL"} · OFFLINE · {new Date(x.updated_utc_ms).toLocaleString()}</span>
                  <b>♥{x.health} · {x.devices} dev · {x.frames} frames{" "}
                    <button className="chipBtn" onClick={() => openSession(x.path)}>Reopen offline</button>{" "}
                    <button className="chipBtn" onClick={async () => { try { const r = await invoke<CompareResult>("session_compare", { oldPath: x.path, current: buildSessionData() }); setCompareResult(r); setNotice(`Compare vs #${x.number}: ${r.summary}`); } catch (err) { setNotice(`Compare: ${String(err)}`); } }}>Compare</button>
                  </b>
                </div>
              ))}
              <div className="chips">
                <button className="chipBtn" onClick={refreshLibrary}>↻ Refresh library</button>
                <button className="chipBtn" onClick={compareLast}>⇄ Compare last session</button>
                <button className="chipBtn" onClick={() => { setSessionLive(true); setLoadedDevices(null); setLoadedFrames(null); setLoadedHealth(null); setNotice("LIVE session — start scan/capture; autosave resumes."); }}>● Back to LIVE</button>
              </div>
              <div className="small">
                Health trend {trendLib.length ? trendLib.map((t) => `#${t.number}:${t.health}`).join(" → ") : "(save sessions to build trend)"} ·
                Compare: new / disappeared / changed / IP-changed · every scan/capture autosaved (SQLite WAL), reopen offline, LIVE vs OFFLINE clear.
              </div>
              {compareResult && (
                <div className="small">
                  <b>Compare:</b> {compareResult.summary}<br />
                  {compareResult.new_devices.length > 0 && <>New: {compareResult.new_devices.join(", ")}<br /></>}
                  {compareResult.disappeared.length > 0 && <>Disappeared: {compareResult.disappeared.join(", ")}<br /></>}
                  {compareResult.changed.length > 0 && <>Changed: {compareResult.changed.join(", ")}<br /></>}
                  {compareResult.ip_changed.length > 0 && <>IP-changed: {compareResult.ip_changed.join(", ")}</>}
                </div>
              )}
            </div>
          </div>
        )}
      </section>

      <footer className="small">
        Safety: serial listen-only passive · live values read-only · no write/command tools in V1 · unmanaged-switch topology inferred, SNMP/LLDP confirms ports ·
        health is a comparison index, not an absolute standard · simulator/sample data always labelled; real scans probe only the selected interface/range, read-only.
      </footer>
    </div>
  );
}
