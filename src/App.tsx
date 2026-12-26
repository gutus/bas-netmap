import { useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { interfaceLabel, type DiscoveredDevice, type NetInterface, type SafeApplyPlan, type ScanResult } from "./discovery";
import { frameTime, groupFrames, ipFramesFromScan, type CaptureStats, type DisplayFrame, type FrameRecord, type SerialPortInfo } from "./serial";
import { buildEvidence, type Analysis, type DhcpResult, type GatewayDnsResult, type LiveValue, type SnmpResult, type SubnetInfo, type TopologyDetection } from "./health";
import { fileToB64, fileToThumb, type BundleResult, type CompareResult, type Completeness, type NoteRecord, type SessionData, type SessionSummary, type Signature } from "./session";
import { fileToBase64, type DriverStatus, type ImportResult } from "./capture";

const pad = (n: number) => String(n).padStart(2, "0");
const slug = (s: string) => s.trim().replace(/[^A-Za-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "NotSet";

function useClock() {
  const [now, setNow] = useState(() => new Date());
  const startRef = useRef(performance.now());
  const [elapsed, setElapsed] = useState(0);
  useEffect(() => {
    const t = setInterval(() => {
      setNow(new Date());
      setElapsed(Math.floor((performance.now() - startRef.current) / 1000));
    }, 1000);
    return () => clearInterval(t);
  }, []);
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || "Local timezone";
  const off = -now.getTimezoneOffset();
  const sign = off >= 0 ? "+" : "−";
  const ah = Math.floor(Math.abs(off) / 60);
  const am = Math.abs(off) % 60;
  return {
    date: now.toLocaleDateString(undefined, { weekday: "short", day: "2-digit", month: "short", year: "numeric" }),
    time: now.toLocaleTimeString(undefined, { hour12: false }),
    tzLabel: `${tz} · UTC${sign}${ah}${am ? ":" + pad(am) : ""}`,
    elapsedLabel: `${pad(Math.floor(elapsed / 3600))}:${pad(Math.floor(elapsed / 60) % 60)}:${pad(elapsed % 60)}`,
    stamp: `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}_${pad(now.getHours())}${pad(now.getMinutes())}`,
  };
}

interface Node {
  id: string; name: string; sub: string; health: number; zone: "ip" | "serial";
  protocols: string[]; ip?: string; detail: string; webUrl?: string | null;
  scan?: DiscoveredDevice; silent?: boolean;
}

export default function App() {
  const clock = useClock();
  const [open, setOpen] = useState(1);
  const [fieldMode, setFieldMode] = useState(false);
  const [notice, setNotice] = useState("Select an interface, then start scan. Results show only devices actually found.");
  const [version, setVersion] = useState("");
  const [interfaces, setInterfaces] = useState<NetInterface[]>([]);
  const [ifaceKey, setIfaceKey] = useState("");
  const [scanResult, setScanResult] = useState<ScanResult | null>(null);
  const [scanning, setScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState("");
  const [timelineLog, setTimelineLog] = useState<string[]>([]);

  const [sessionName, setSessionName] = useState("");
  const [area, setArea] = useState("");
  const [engineer, setEngineer] = useState("");
  const [expected, setExpected] = useState<string[]>([]);
  const [eth, setEth] = useState({ iface: "", profile: "Private", mode: "DHCP", ip: "", cidr: "", gateway: "", dns: "", scan: "", bacnetPort: "47808" });
  const [ser, setSer] = useState({ port: "", protocol: "Auto-detect", baud: "9600", format: "8N1", range: "1-32", mode: "Listen-only" });
  const [serialPorts, setSerialPorts] = useState<SerialPortInfo[]>([]);
  const [captureRunning, setCaptureRunning] = useState(false);
  const [liveFrames, setLiveFrames] = useState<FrameRecord[]>([]);
  const [serialStats, setSerialStats] = useState<CaptureStats | null>(null);
  const [driver, setDriver] = useState<DriverStatus | null>(null);
  const [showDriverGuide, setShowDriverGuide] = useState(false);
  const [importedFrames, setImportedFrames] = useState<FrameRecord[]>([]);
  const [safePlan, setSafePlan] = useState<SafeApplyPlan | null>(null);
  const [presets, setPresets] = useState<{ name: string; eth: typeof eth; ser: typeof ser }[]>(() => {
    try { return JSON.parse(localStorage.getItem("basnet-presets") || "[]"); } catch { return []; }
  });
  const [presetName, setPresetName] = useState("");

  const [analysis, setAnalysis] = useState<Analysis | null>(null);
  const [topology, setTopology] = useState<TopologyDetection | null>(null);
  const [positions, setPositions] = useState<Record<string, { x: number; y: number }>>({});
  const mapRef = useRef<HTMLDivElement>(null);
  const [filter, setFilter] = useState("all");
  const [selectedId, setSelectedId] = useState("");
  const [action, setAction] = useState("");
  const [pingSamples, setPingSamples] = useState<(number | null)[]>([]);
  const [pinging, setPinging] = useState(false);
  const [note, setNote] = useState("");
  const [noteTag, setNoteTag] = useState("Observation");
  const [notes, setNotes] = useState<NoteRecord[]>([]);
  const [liveCfg, setLiveCfg] = useState({ protocol: "", label: "", objectType: "", instance: "", unit: "", address: "", quantity: "", dataType: "u16", scale: "", offset: "", unitLabel: "" });
  const [liveValue, setLiveValue] = useState<LiveValue | null>(null);
  const [liveAuto, setLiveAuto] = useState(false);
  const [valueSnapshots, setValueSnapshots] = useState<string[]>([]);

  const [tool, setTool] = useState("");
  const [toolResult, setToolResult] = useState("");
  const [toolBusy, setToolBusy] = useState(false);
  const [dhcpServers, setDhcpServers] = useState<string[]>([]);
  const [gatewayOk, setGatewayOk] = useState<boolean | null>(null);
  const [dnsOk, setDnsOk] = useState<boolean | null>(null);
  const [snmpCommunity, setSnmpCommunity] = useState("");
  const [snmpResult, setSnmpResult] = useState<SnmpResult | null>(null);
  const [modbusFrom, setModbusFrom] = useState("1");
  const [modbusTo, setModbusTo] = useState("16");
  const [dnsName, setDnsName] = useState("");

  const [frameFilter, setFrameFilter] = useState("all");
  const [followLive, setFollowLive] = useState(true);
  const [selectedFrame, setSelectedFrame] = useState<DisplayFrame | null>(null);
  const [bookmarks, setBookmarks] = useState<Set<string>>(new Set());
  const [checked, setChecked] = useState<Set<string>>(new Set());
  const [dismissed, setDismissed] = useState<Record<string, string>>({});
  const [resolvedIds, setResolvedIds] = useState<string[]>([]);
  const [retesting, setRetesting] = useState(false);
  const [watchOn, setWatchOn] = useState(false);
  const [watchInterval, setWatchInterval] = useState(60);
  const [watchAlerts, setWatchAlerts] = useState<{ level: string; text: string; time: string }[]>([]);
  const [snapshots, setSnapshots] = useState<{ time: string; health: number; ip: number | null; serial: number | null; devices: number; errors: number }[]>([]);
  const [replay, setReplay] = useState(100);
  const watchPrev = useRef<unknown>(null);

  const [reportType, setReportType] = useState("BeforeFix");
  const [include, setInclude] = useState<Record<string, boolean>>({ health: true, topology: true, inventory: true, frames: true, checklist: true, notes: true, timeline: true, signoff: true });
  const [signed, setSigned] = useState(false);
  const sigRef = useRef<HTMLCanvasElement>(null);
  const drawing = useRef(false);
  const currentStroke = useRef<[number, number][]>([]);
  const [sigStrokes, setSigStrokes] = useState<[number, number][][]>([]);
  const [sigImage, setSigImage] = useState<Signature["image"]>(null);
  const [sessionNumber, setSessionNumber] = useState(1);
  const [sessionLive, setSessionLive] = useState(true);
  const [autosaveState, setAutosaveState] = useState("not saved yet");
  const [library, setLibrary] = useState<SessionSummary[]>([]);
  const [trendLib, setTrendLib] = useState<{ number: number; health: number }[]>([]);
  const [compareResult, setCompareResult] = useState<CompareResult | null>(null);
  const [bundle, setBundle] = useState<BundleResult | null>(null);
  const [evidenceInfo, setEvidenceInfo] = useState<Completeness | null>(null);
  const [loadedDevices, setLoadedDevices] = useState<SessionData["devices"] | null>(null);
  const [loadedFrames, setLoadedFrames] = useState<SessionData["frames"] | null>(null);
  const [loadedHealth, setLoadedHealth] = useState<number | null>(null);
  const sessionCreated = useRef(Date.now());

  const selectedIface = interfaces.find((i) => `${i.name}|${i.ipv4 ?? ""}` === ifaceKey);
  const logTimeline = (entries: string[]) =>
    setTimelineLog((t) => [...entries.map((e) => `${clock.time} · ${e}`), ...t].slice(0, 60));

  function selectInterface(iface: NetInterface) {
    setIfaceKey(`${iface.name}|${iface.ipv4 ?? ""}`);
    setEth((e) => ({
      ...e, iface: iface.name, ip: iface.ipv4 ?? "", cidr: iface.netmask ?? "",
      gateway: iface.gateway ?? "", scan: iface.cidr ?? "",
    }));
    if (iface.warning) setNotice(iface.warning);
  }

  useEffect(() => {
    invoke<{ name: string; version: string }>("app_info")
      .then((i) => setVersion(`v${i.version}`)).catch(() => setVersion(""));
    invoke<NetInterface[]>("list_network_interfaces").then((list) => {
      setInterfaces(list);
      const first = list.find((i) => i.ipv4 && !i.is_loopback) ?? list[0];
      if (first) selectInterface(first);
    }).catch(() => setInterfaces([]));
    invoke<SerialPortInfo[]>("serial_ports").then(setSerialPorts).catch(() => setSerialPorts([]));
    invoke<DriverStatus>("capture_driver_status").then(setDriver).catch(() => setDriver(null));
    const unP = listen<{ message: string; done: number; total: number }>("scan-progress",
      (e) => setScanProgress(`${e.payload.message} (${e.payload.done}/${e.payload.total})`));
    const unF = listen<FrameRecord>("serial-frame", (e) => setLiveFrames((f) => [...f.slice(-999), e.payload]));
    const unS = listen<CaptureStats>("serial-stats", (e) => setSerialStats(e.payload));
    refreshLibrary();
    invoke<number>("session_next_number").then((n) => setSessionNumber(Math.max(1, n))).catch(() => {});
    return () => { unP.then((f) => f()).catch(() => {}); unF.then((f) => f()).catch(() => {}); unS.then((f) => f()).catch(() => {}); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function startScan() {
    if (scanning) return;
    if (!selectedIface) { setNotice("No network interface selected — check Section 1."); setOpen(1); return; }
    if (!eth.scan.trim()) { setNotice("Scan range is empty — select an interface or enter a range in Section 1."); setOpen(1); return; }
    setOpen(2); setScanning(true); setScanProgress("Starting scan…");
    try {
      const result = await invoke<ScanResult>("scan_network", {
        request: {
          interface_name: selectedIface.name, interface_kind: selectedIface.kind,
          scan_range: eth.scan, bacnet_port: Number(eth.bacnetPort) || 47808,
          broadcast: selectedIface.broadcast,
          wifi_signal_dbm: selectedIface.wifi?.signal_dbm ?? null,
          modbus_port_override: null, loopback_probe: false,
        },
      });
      setScanResult(result); setLoadedDevices(null); setLoadedFrames(null); setLoadedHealth(null);
      setSessionLive(true); setPositions({});
      logTimeline(result.timeline);
      setNotice(`Scan complete on ${selectedIface.name}: ${result.devices.length} device(s). ${result.warnings.join(" ")}`);
    } catch (err) { setNotice(`Scan failed: ${String(err)}`); }
    finally { setScanning(false); setScanProgress(""); }
  }

  async function toggleCapture() {
    if (captureRunning) {
      try {
        const stats = await invoke<CaptureStats>("serial_capture_stop");
        setSerialStats(stats); setCaptureRunning(false);
        logTimeline([`Serial capture stopped: ${stats.frames} frames, ${stats.errors} errors`]);
        setNotice(`Capture stopped — ${stats.frames} frames · ${stats.errors} errors · bus load ${stats.bus_load_percent}%.`);
      } catch (err) { setCaptureRunning(false); setNotice(`Stop capture: ${String(err)}`); }
      return;
    }
    if (!ser.port) { setNotice("Select a serial port in Section 1 first."); setOpen(1); return; }
    if (ser.mode === "Active-read" && !window.confirm(`Active-read transmits read-only polls on ${ser.port}. Listen-only never transmits. Continue?`)) return;
    try {
      setLiveFrames([]); setSerialStats(null);
      const stats = await invoke<CaptureStats>("serial_capture_start", {
        config: {
          source: ser.port,
          protocol: ser.protocol === "Modbus RTU" ? "modbus" : ser.protocol === "BACnet MS/TP" ? "mstp" : ser.protocol === "Raw Hex/ASCII" ? "raw" : "auto",
          baud: Number(ser.baud) || 9600, format: ser.format, range: ser.range,
          mode: ser.mode === "Active-read" ? "active-read" : "listen-only",
          utc_offset_min: -new Date().getTimezoneOffset(), faults: [],
        },
      });
      setSerialStats(stats); setCaptureRunning(true); setOpen(3); setSessionLive(true);
      logTimeline([`Serial capture started: ${stats.label}`]);
      setNotice(`Capture running — ${stats.label}.`);
    } catch (err) { setNotice(`Capture failed: ${String(err)}`); }
  }

  const ipFrames = useMemo(() => scanResult ? ipFramesFromScan(scanResult, -new Date().getTimezoneOffset()) : [], [scanResult]);
  const allFrames: FrameRecord[] = loadedFrames ?? [...ipFrames, ...liveFrames, ...importedFrames];
  const grouped = useMemo(() => groupFrames(allFrames), [allFrames]);
  const frameProtocols = [...new Set(grouped.map((f) => f.filter))];
  const visibleFrames = grouped.filter((f) =>
    frameFilter === "all" ? true : frameFilter === "errors" ? f.error : f.filter === frameFilter);
  const errorCount = grouped.filter((f) => f.error).reduce((a, f) => a + f.count, 0);

  const nodes: Node[] = useMemo(() => {
    if (loadedDevices) return loadedDevices.map((d) => ({
      id: d.key, name: d.name, sub: d.ip ?? d.protocol, health: d.health,
      zone: d.zone as "ip" | "serial", protocols: [d.zone], ip: d.ip ?? undefined,
      detail: d.detail, webUrl: null,
    }));
    const ip: Node[] = (scanResult?.devices ?? []).map((d) => ({
      id: `ip-${d.ip}`,
      name: d.bacnet?.object_name || d.hostname || d.web_title || d.vendor || "Not identified",
      sub: d.ip, health: d.health, zone: "ip", protocols: d.protocols, ip: d.ip,
      detail: "", webUrl: d.web_url, scan: d,
    }));
    const serial: Node[] = (serialStats?.devices ?? []).map((d) => ({
      id: `serial-${d.key}`, name: d.name, sub: d.protocol, health: d.health,
      zone: "serial", protocols: ["serial", d.protocol.includes("MS/TP") ? "mstp" : "modbus"],
      detail: d.detail, silent: d.silent,
    }));
    return [...ip, ...serial];
  }, [scanResult, serialStats, loadedDevices]);

  const device = nodes.find((n) => n.id === selectedId) ?? nodes[0];
  const hasEvidence = !!scanResult || !!serialStats || !!loadedDevices;
  const displayHealth = analysis?.health.overall ?? loadedHealth;

  // Topology detection from evidence.
  useEffect(() => {
    if (!hasEvidence) { setTopology(null); return; }
    invoke<TopologyDetection>("topology_detect", {
      evidence: {
        gateway_ip: eth.gateway || null,
        device_ips: (scanResult?.devices ?? []).map((d) => d.ip),
        switch_ips: snmpResult ? [snmpResult.ip] : [],
        neighbor_links: snmpResult ? snmpResult.lldp_neighbors.map((n) => [snmpResult.ip, n]) : [],
        serial_protocol: ser.protocol,
        serial_device_count: serialStats?.devices.length ?? 0,
        token_seen: liveFrames.some((f) => f.summary.toLowerCase().includes("token")),
      },
    }).then(setTopology).catch(() => setTopology(null));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scanResult, serialStats, snmpResult]);

  function defaultPos(n: Node) {
    if (loadedDevices) {
      const d = loadedDevices.find((x) => x.key === n.id);
      if (d) return { x: d.x, y: d.y };
    }
    const ipNodes = nodes.filter((x) => x.zone === "ip");
    if (n.zone === "serial") {
      const s = nodes.filter((x) => x.zone === "serial");
      const i = s.findIndex((x) => x.id === n.id);
      return { x: s.length === 1 ? 50 : 14 + (i * 72) / Math.max(1, s.length - 1), y: 86 };
    }
    const centerIp = topology?.center ?? eth.gateway;
    if (topology?.kind === "star" && n.ip === centerIp) return { x: 50, y: 34 };
    const others = ipNodes.filter((x) => !(topology?.kind === "star" && x.ip === centerIp));
    const i = Math.max(0, others.findIndex((x) => x.id === n.id));
    const a = (i / Math.max(1, others.length)) * Math.PI * 2 - Math.PI / 2;
    return { x: 50 + 38 * Math.cos(a), y: 34 + 24 * Math.sin(a) };
  }
  const posOf = (n: Node, _idx?: number) => positions[n.id] ?? defaultPos(n);

  function dragNode(e: React.PointerEvent, n: Node) {
    const map = mapRef.current; if (!map) return;
    const startX = e.clientX, startY = e.clientY;
    let moved = false;
    const move = (m: PointerEvent) => {
      if (Math.abs(m.clientX - startX) + Math.abs(m.clientY - startY) > 4) moved = true;
      if (!moved) return;
      const r = map.getBoundingClientRect();
      setPositions((p) => ({ ...p, [n.id]: {
        x: Math.min(94, Math.max(6, ((m.clientX - r.left) / r.width) * 100)),
        y: Math.min(94, Math.max(10, ((m.clientY - r.top) / r.height) * 100)),
      } }));
    };
    const up = () => {
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerup", up);
      if (!moved) { setSelectedId(n.id); setAction(""); setPingSamples([]); setPinging(false); setLiveValue(null); }
    };
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", up);
  }

  // Health + advisor from evidence only.
  useEffect(() => {
    if (!scanResult && !serialStats) { setAnalysis(null); return; }
    const t = setTimeout(() => {
      const evidence = buildEvidence({
        scan: scanResult, serial: serialStats, frames: [...liveFrames, ...importedFrames],
        interfaceKind: selectedIface?.kind ?? "ethernet",
        wifiSignal: selectedIface?.wifi?.signal_dbm ?? null,
        laptopIp: eth.ip || null, gateway: eth.gateway || null,
        scanRange: scanResult?.scan_range ?? eth.scan,
        pingSamples, pingDeviceIp: device?.ip ?? null,
        resolvedIds, expectedProtocols: expected,
        dhcpServers, gatewayOk, dnsOk,
      });
      invoke<Analysis>("analyze_evidence", { evidence }).then((a) => {
        setAnalysis(a);
        setSnapshots((sn) => {
          const snap = { time: clock.time, health: a.health.overall, ip: a.health.ip_score, serial: a.health.serial_score, devices: a.health.devices_worst_first.length, errors: errorCount };
          return sn.length && sn[sn.length - 1].health === snap.health && sn[sn.length - 1].devices === snap.devices ? sn : [...sn.slice(-19), snap];
        });
      }).catch(() => setAnalysis(null));
    }, 400);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scanResult, serialStats, liveFrames.length, resolvedIds, expected, dhcpServers, gatewayOk, dnsOk, pingSamples.length]);

  useEffect(() => {
    if (!watchOn) return;
    const t = setInterval(() => { startScan(); }, Math.max(15, watchInterval) * 1000);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [watchOn, watchInterval, ifaceKey]);

  useEffect(() => {
    if (!analysis) return;
    const snapshot = {
      health: analysis.health.overall,
      devices: analysis.health.devices_worst_first.map((d) => ({ key: d.key, name: d.name, health: d.health, online: d.health > 0 })),
      error_frames: errorCount,
    };
    if (watchPrev.current) {
      invoke<{ level: string; text: string }[]>("watch_evaluate", { prev: watchPrev.current, next: snapshot })
        .then((alerts) => {
          if (alerts.length) {
            setWatchAlerts((a) => [...alerts.map((x) => ({ ...x, time: clock.time })), ...a].slice(0, 20));
            logTimeline(alerts.map((x) => `Watch ${x.level}: ${x.text}`));
          }
        }).catch(() => {});
    }
    watchPrev.current = snapshot;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [analysis]);

  useEffect(() => {
    if (!pinging || !device?.ip) return;
    let cancelled = false;
    const tick = async () => {
      try {
        const r = await invoke<{ ip: string; ms: number | null }>("ping_device", { ip: device.ip });
        if (!cancelled) setPingSamples((s) => [...s.slice(-29), r.ms]);
      } catch { if (!cancelled) setPingSamples((s) => [...s.slice(-29), null]); }
    };
    tick();
    const t = setInterval(tick, 1000);
    return () => { cancelled = true; clearInterval(t); };
  }, [pinging, device?.ip]);

  async function readLiveValue() {
    if (!device) return;
    const proto = liveCfg.protocol;
    if (!proto) { setNotice("Choose a protocol first."); return; }
    if (proto === "bacnet" && (!liveCfg.objectType || !liveCfg.instance)) { setNotice("Enter BACnet object type and instance — no preset point is assumed."); return; }
    if (proto !== "bacnet" && (!liveCfg.unit || !liveCfg.address)) { setNotice("Enter Modbus unit and register address — no preset point is assumed."); return; }
    if (proto === "modbus-rtu" && ser.mode !== "Active-read" &&
      !window.confirm("Active-read transmits a read-only Modbus poll on the serial bus. Continue?")) return;
    try {
      const value = await invoke<LiveValue>("read_live_value", {
        request: {
          kind: proto, ip: device.ip ?? null,
          port: proto === "bacnet" ? Number(eth.bacnetPort) || 47808 : 502,
          bacnet_object_type: Number(liveCfg.objectType) || 0,
          bacnet_instance: Number(liveCfg.instance) || 0,
          modbus_unit: Number(liveCfg.unit) || 0, modbus_function: 3,
          modbus_address: Number(liveCfg.address) || 0,
          modbus_quantity: Number(liveCfg.quantity) || 1,
          data_type: liveCfg.dataType,
          scale: liveCfg.scale === "" ? 1 : Number(liveCfg.scale),
          offset: liveCfg.offset === "" ? 0 : Number(liveCfg.offset),
          unit: liveCfg.unitLabel, label: liveCfg.label || "Value",
          serial_port: ser.port || null, baud: Number(ser.baud) || 9600, format: ser.format,
        },
      });
      setLiveValue(value);
    } catch (err) { setLiveValue(null); setNotice(`Read live values: ${String(err)}`); }
  }
  useEffect(() => {
    if (!liveAuto) return;
    const t = setInterval(readLiveValue, 3000);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [liveAuto, device?.id, liveCfg]);

  async function runTool(kind: string) {
    setTool(kind); setToolResult(""); setToolBusy(true);
    try {
      if (kind === "duplicate" || kind === "freeip") {
        const result = await invoke<{ duplicates: { ip: string; macs: string[] }[]; free_ips: string[]; note: string }>("ip_tools", {
          request: {
            cidr: eth.scan, used: (scanResult?.devices ?? []).map((d) => d.ip),
            reserved: [eth.ip, eth.gateway].filter(Boolean),
            entries: (scanResult?.devices ?? []).map((d) => ({ ip: d.ip, mac: d.mac })),
          },
        });
        let subnet = "";
        if (kind === "freeip") {
          const info = await invoke<SubnetInfo>("subnet_calculate", { input: eth.scan, containsIp: eth.ip || null }).catch(() => null);
          if (info) subnet = `\n${info.cidr} · network ${info.network} · broadcast ${info.broadcast} · hosts ${info.first_host}–${info.last_host} (${info.host_count})`;
        }
        setToolResult(kind === "duplicate"
          ? result.duplicates.length
            ? result.duplicates.map((d) => `Duplicate ${d.ip}: ${d.macs.join(", ")}`).join("\n")
            : "No duplicate IP found in scan evidence."
          : `Verified free candidates: ${result.free_ips.join(", ") || "none"}${subnet}\n${result.note}`);
        logTimeline([`Tool ${kind}: done`]);
      } else if (kind === "dhcp") {
        const r = await invoke<DhcpResult>("dhcp_check");
        setDhcpServers(r.offers.map((o) => o.server_ip));
        setToolResult(`${r.note}${r.offers.map((o) => `\nServer ${o.server_ip} offered ${o.offered_ip}`).join("")}`);
        logTimeline([`Rogue DHCP check: ${r.note}`]);
      } else if (kind === "gateway") {
        const r = await invoke<GatewayDnsResult>("gateway_dns_test", { gateway: eth.gateway || null, dnsName });
        setGatewayOk(r.gateway_ok); setDnsOk(r.dns_ok);
        setToolResult(`${r.verdict}\nGateway ${r.gateway ?? "not configured"}${r.gateway_ms != null ? ` · ${r.gateway_ms.toFixed(1)} ms` : ""} · DNS ${r.dns_name} → ${r.dns_resolved.join(", ") || "no resolution"}`);
        logTimeline([`Gateway/DNS test: ${r.verdict}`]);
      } else if (kind === "bacnet") {
        const r = await invoke<{ devices: { ip: string; instance: number; object_name: string | null }[]; note: string }>("bacnet_discovery", {
          broadcast: selectedIface?.broadcast ?? null,
          targets: (scanResult?.devices ?? []).map((d) => d.ip),
          port: Number(eth.bacnetPort) || 47808,
        });
        setToolResult(`${r.note}${r.devices.map((d) => `\n${d.ip} · instance ${d.instance}${d.object_name ? ` · ${d.object_name}` : ""}`).join("")}`);
        logTimeline([`BACnet discovery: ${r.note}`]);
      } else if (kind === "modbus") {
        if (!device?.ip) { setToolResult("Select an IP device in the topology first."); return; }
        const r = await invoke<{ units: { unit_id: number; vendor_name: string | null; product_name: string | null; exception: string | null }[]; note: string }>("modbus_unit_scan", {
          ip: device.ip, port: 502, from: Number(modbusFrom) || 1, to: Number(modbusTo) || 16,
        });
        setToolResult(`${r.note}${r.units.map((u) => `\nUnit ${u.unit_id}${u.vendor_name ? ` · ${u.vendor_name}` : ""}${u.product_name ? ` · ${u.product_name}` : ""}${u.exception ? ` · ${u.exception}` : ""}`).join("")}`);
        logTimeline([`Modbus unit scan ${device.ip}: ${r.note}`]);
      } else if (kind === "snmp") {
        if (!device?.ip) { setToolResult("Select the switch/gateway device in the topology first."); return; }
        if (!snmpCommunity.trim()) { setToolResult("Enter the SNMP read community first."); return; }
        const r = await invoke<SnmpResult>("snmp_probe", { ip: device.ip, port: 161, community: snmpCommunity });
        setSnmpResult(r);
        setToolResult(`${r.sys_name ?? r.ip}${r.sys_descr ? ` · ${r.sys_descr}` : ""}\nInterfaces: ${r.interfaces.join(", ") || "—"}\nLLDP neighbors: ${r.lldp_neighbors.join(", ") || "none reported"}\n${r.note}`);
        logTimeline([`SNMP ${r.ip}: ${r.note}`]);
      }
    } catch (err) { setToolResult(String(err)); }
    finally { setToolBusy(false); }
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

  async function safeApply(actionKind: "plan" | "execute" | "restore") {
    try {
      if (actionKind === "restore") {
        const results = await invoke<{ label: string; success: boolean; output: string }[]>("safe_restore");
        setNotice(`Restore: ${results.map((r) => `${r.label} ${r.success ? "✓" : "✗ " + r.output}`).join(" · ")}`);
        logTimeline(["Safe Apply restore executed"]);
        return;
      }
      if (actionKind === "execute") {
        if (!window.confirm(`Apply connection settings to ${eth.iface}? Previous settings are snapshotted for restore.`)) return;
        const results = await invoke<{ label: string; success: boolean; output: string }[]>("safe_apply_execute",
          { target: connectionSettings(false), snapshot: connectionSettings(true) });
        setNotice(`Apply: ${results.map((r) => `${r.label} ${r.success ? "✓" : "✗ " + r.output}`).join(" · ")}`);
        logTimeline([`Safe Apply executed on ${eth.iface}`]);
        return;
      }
      const plan = await invoke<SafeApplyPlan>("safe_apply_plan",
        { target: connectionSettings(false), snapshot: connectionSettings(true) });
      setSafePlan(plan);
      setNotice(plan.conflict_found ? `IP-conflict guard: ${plan.conflict_detail} — apply blocked.` : `Dry-run ready. ${plan.conflict_detail}. ${plan.admin_message}`);
    } catch (err) { setNotice(`Safe Apply: ${String(err)}`); }
  }

  async function retestChecked() {
    if (!analysis) return;
    const items = analysis.advisor.filter((a) => checked.has(a.id) && !dismissed[a.id])
      .map((a) => ({ id: a.id, retest_kind: a.retest_kind, retest_target: a.retest_target }));
    if (!items.length) { setNotice("Tick fixed advisor items first, then retest."); return; }
    setRetesting(true);
    try {
      const results = await invoke<{ id: string; resolved: boolean; detail: string }[]>("retest_items", {
        request: { items, bacnet_port: Number(eth.bacnetPort) || 47808, modbus_port: 502 },
      });
      const resolved = results.filter((r) => r.resolved).map((r) => r.id);
      if (resolved.length) setResolvedIds((r) => [...new Set([...r, ...resolved])]);
      logTimeline(results.map((r) => `Retest ${r.id}: ${r.resolved ? "resolved" : r.detail}`));
      setNotice(`Retest: ${results.map((r) => `${r.id} ${r.resolved ? "✓" : "✗ " + r.detail}`).join(" · ")}`);
    } catch (err) { setNotice(`Retest: ${String(err)}`); }
    finally { setRetesting(false); }
  }

  function buildSessionData(): SessionData {
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || "Local timezone";
    return {
      meta: {
        name: sessionName, area, engineer, number: sessionNumber, report_type: reportType,
        simulator: false, created_utc_ms: sessionCreated.current, updated_utc_ms: Date.now(),
        timezone: tz, utc_offset_min: -new Date().getTimezoneOffset(),
        health: displayHealth ?? 0,
      },
      settings: { eth, ser, expected, topology },
      devices: nodes.map((n, i) => {
        const p = posOf(n, i);
        return {
          key: n.id, name: n.name, ip: n.ip ?? null, mac: n.scan?.mac ?? null,
          vendor: n.scan?.vendor ?? null, protocol: n.protocols.join("/"), zone: n.zone,
          health: n.health, detail: n.detail || n.sub,
          link: n.health < 40 ? "problem" : snmpResult && n.ip === snmpResult.ip ? "confirmed" : "inferred",
          x: p.x, y: p.y,
        };
      }),
      frames: allFrames.map((f) => ({
        id: f.id, ts_utc_ms: f.ts_utc_ms, utc_offset_min: f.utc_offset_min, source: f.source,
        protocol: f.protocol, filter: f.filter, summary: f.summary, error: f.error,
        group_key: f.group_key, decode: f.decode, hex: f.hex, explain: f.explain,
        bookmarked: bookmarks.has(f.group_key),
      })),
      health: analysis?.health ?? null,
      health_snapshots: snapshots,
      advisor: (analysis?.advisor ?? []).map((a) => ({ ...a, dismissed_reason: dismissed[a.id] ?? null })),
      advisor_checked: [...checked],
      notes, timeline: [...timelineLog].reverse(), value_snapshots: valueSnapshots, include,
      signature: signed && (sigStrokes.some((st) => st.length > 1) || sigImage) ? {
        signer: engineer, signed_utc_ms: Date.now(), timezone: tz,
        utc_offset_min: -new Date().getTimezoneOffset(), strokes: sigStrokes, image: sigImage,
      } : null,
    };
  }

  async function refreshLibrary() {
    try {
      const [list, trend] = await Promise.all([
        invoke<SessionSummary[]>("session_list"),
        invoke<{ number: number; health: number }[]>("session_trend"),
      ]);
      setLibrary(list); setTrendLib(trend); return list;
    } catch { return []; }
  }

  async function saveSessionNow() {
    try {
      const path = await invoke<string>("session_save", { data: buildSessionData() });
      setAutosaveState(`saved ${clock.time}`);
      setNotice(`Session saved: ${path}`);
      logTimeline([`Session saved: ${path}`]);
      refreshLibrary();
    } catch (err) { setNotice(`Save session: ${String(err)}`); }
  }

  async function exportEvidence() {
    try {
      const now = new Date();
      const result = await invoke<BundleResult>("evidence_export", {
        request: {
          data: buildSessionData(), local_stamp: clock.stamp,
          local_year: String(now.getFullYear()), local_month: pad(now.getMonth() + 1),
          local_time_label: `${clock.date} ${clock.time} ${clock.tzLabel}`,
        },
      });
      setBundle(result);
      setNotice(`Evidence bundle → ${result.directory} · SHA-256 ${result.sha256.slice(0, 16)}… ${result.warnings.join(" ")}`);
      logTimeline([`Evidence exported: ${result.zip}`]);
      refreshLibrary();
    } catch (err) { setNotice(`Evidence export: ${String(err)}`); }
  }

  async function openSession(path: string) {
    try {
      const data = await invoke<SessionData>("session_open", { path });
      setSessionName(data.meta.name); setArea(data.meta.area); setEngineer(data.meta.engineer);
      setSessionNumber(data.meta.number); setReportType(data.meta.report_type);
      setInclude(data.include); setNotes(data.notes);
      setTimelineLog([...data.timeline].reverse());
      setValueSnapshots(data.value_snapshots);
      setChecked(new Set(data.advisor_checked));
      setBookmarks(new Set(data.frames.filter((f) => f.bookmarked).map((f) => f.group_key)));
      setLoadedDevices(data.devices); setLoadedFrames(data.frames);
      setLoadedHealth(data.meta.health); setAnalysis(null); setSessionLive(false); setPositions({});
      setSigned(!!data.signature);
      setSigStrokes(data.signature?.strokes ?? []); setSigImage(data.signature?.image ?? null);
      setNotice(`Offline session reopened — ${data.devices.length} devices, ${data.frames.length} frames.`);
      setOpen(2);
    } catch (err) { setNotice(`Open session: ${String(err)}`); }
  }

  async function compareLast() {
    const list = library.length ? library : await refreshLibrary();
    const prev = list.find((x) => x.number !== sessionNumber) ?? list[0];
    if (!prev) { setNotice("No saved session to compare yet."); return; }
    try {
      const result = await invoke<CompareResult>("session_compare", { oldPath: prev.path, current: buildSessionData() });
      setCompareResult(result);
      setNotice(`Compare: ${result.summary}`);
    } catch (err) { setNotice(`Compare: ${String(err)}`); }
  }

  async function addNote(photo?: File, target?: string) {
    if (!note.trim() && !photo) { setNotice("Write the note first, or attach a photo."); return; }
    const rec: NoteRecord = {
      ts_utc_ms: Date.now(), utc_offset_min: -new Date().getTimezoneOffset(),
      device: target ?? device?.name ?? "General", tag: noteTag,
      text: note.trim() || "(photo)", photo_name: photo?.name ?? null,
      photo_b64: photo ? await fileToB64(photo) : null,
      photo_thumb: photo ? await fileToThumb(photo).catch(() => null) : null,
    };
    setNotes((n) => [...n, rec]);
    logTimeline([`Note [${rec.tag}] ${rec.device}: ${rec.text}`]);
    setNote("");
    setNotice("Note added to timeline and PDF evidence.");
  }

  useEffect(() => {
    if (!sessionLive || (!scanResult && !serialStats && notes.length === 0)) return;
    const t = setTimeout(() => {
      invoke<string>("session_autosave", { data: buildSessionData() })
        .then(() => setAutosaveState(`autosaved ${clock.time}`)).catch(() => {});
    }, 2000);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scanResult, serialStats, liveFrames.length, notes.length, checked, positions]);

  useEffect(() => {
    const t = setTimeout(() => {
      invoke<Completeness>("evidence_preview", { data: buildSessionData(), localStamp: clock.stamp })
        .then(setEvidenceInfo).catch(() => setEvidenceInfo(null));
    }, 600);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sessionName, area, engineer, reportType, include, signed, notes.length, bookmarks, analysis, sessionNumber]);

  const baseName = evidenceInfo?.base_name ??
    `${clock.stamp}_${slug(sessionName)}_${slug(area)}_${slug(engineer)}_Health${displayHealth ?? "NA"}_${reportType}_Session${String(sessionNumber).padStart(3, "0")}`;

  const applyTemplate = (name: string) => {
    if (name === "DHCP") setEth((e) => ({ ...e, mode: "DHCP" }));
    if (name === "Static IP") setEth((e) => ({ ...e, mode: "Static IP" }));
    if (name === "BACnet/IP") { setEth((e) => ({ ...e, mode: "Static IP", bacnetPort: "47808" })); setExpected((x) => [...new Set([...x, "bacnet-ip"])]); }
    if (name === "Modbus TCP") { setEth((e) => ({ ...e, mode: "Static IP" })); setExpected((x) => [...new Set([...x, "modbus-tcp"])]); }
    if (name === "Modbus RTU") { setSer((s) => ({ ...s, protocol: "Modbus RTU", baud: "9600", format: "8N1" })); setExpected((x) => [...new Set([...x, "modbus-rtu"])]); }
    if (name === "BACnet MS/TP") { setSer((s) => ({ ...s, protocol: "BACnet MS/TP", baud: "38400", format: "8N1" })); setExpected((x) => [...new Set([...x, "bacnet-mstp"])]); }
    if (name === "Raw Hex/ASCII") setSer((s) => ({ ...s, protocol: "Raw Hex/ASCII" }));
    setNotice(`Template applied: ${name}.`);
  };

  const pingStats = () => {
    const ok = pingSamples.filter((v): v is number => v !== null);
    const avg = ok.length ? ok.reduce((a, b) => a + b, 0) / ok.length : null;
    const jitter = ok.length > 1 ? ok.slice(1).reduce((a, v, i) => a + Math.abs(v - ok[i]), 0) / (ok.length - 1) : null;
    return { sent: pingSamples.length, loss: pingSamples.length ? Math.round(((pingSamples.length - ok.length) / pingSamples.length) * 100) : 0, avg, jitter, min: ok.length ? Math.min(...ok) : null, max: ok.length ? Math.max(...ok) : null };
  };

  const sectionHead = (n: number, title: string, badge: string) => (
    <button className="secHead" onClick={() => setOpen(open === n ? 0 : n)}>
      <b>{n} · {title}</b>
      <span><span className="badge">{badge}</span> <span className="chev">{open === n ? "⌃" : "⌄"}</span></span>
    </button>
  );

  const healthBadge = displayHealth != null ? `♥ ${displayHealth} ${analysis?.health.label ?? ""}` : "No scan yet";
  const advisorItems = (analysis?.advisor ?? []).filter((a) => !dismissed[a.id]);
  const snap = snapshots.length ? snapshots[Math.min(snapshots.length - 1, Math.floor((replay / 100) * snapshots.length))] : null;
  const visibleNodes = nodes.filter((n) =>
    filter === "all" ? true : filter === "problems" ? n.health < 65 || n.silent :
    filter === "ip" ? n.zone === "ip" : filter === "serial" ? n.zone === "serial" :
    n.protocols.includes(filter));
  const nodeFilters = ["all", ...(nodes.some((n) => n.health < 65) ? ["problems"] : []),
    ...(nodes.some((n) => n.zone === "ip") ? ["ip"] : []),
    ...(nodes.some((n) => n.zone === "serial") ? ["serial"] : []),
    ...(nodes.some((n) => n.protocols.includes("bacnet")) ? ["bacnet"] : []),
    ...(nodes.some((n) => n.protocols.includes("modbus")) ? ["modbus"] : [])];
  const filterLabel: Record<string, string> = { all: "All", problems: "Problems only", ip: "IP Network", serial: "Serial", bacnet: "BACnet/IP", modbus: "Modbus" };

  const sigPoint = (e: React.PointerEvent) => {
    const c = sigRef.current!; const r = c.getBoundingClientRect();
    return { x: (e.clientX - r.left) / r.width, y: (e.clientY - r.top) / r.height, px: (e.clientX - r.left) * (c.width / r.width), py: (e.clientY - r.top) * (c.height / r.height) };
  };

  return (
    <div className={`app ${fieldMode ? "field" : ""}`}>
      <div className="head">
        <div>
          <div className="brand">BAS <span>NetMap</span> <span className="small">{version}</span></div>
          <div className="small">
            {sessionName || "Session not set"} · {area || "Area not set"} · {engineer || "Engineer not set"}
          </div>
          <div className="small">
            Session #{String(sessionNumber).padStart(3, "0")} · <span className="live">{sessionLive ? "● LIVE" : "○ OFFLINE"}</span> · {autosaveState}
            {selectedIface ? ` · ${selectedIface.name}` : ""}
          </div>
        </div>
        <div className="clock">
          <span className="small">{clock.date}</span>
          <b>{clock.time}</b>
          <span className="small">{clock.tzLabel} · elapsed {clock.elapsedLabel}</span>
        </div>
      </div>

      <div className="chips">
        <button className="btn" onClick={saveSessionNow}>Save session</button>
        <button className="btn primary" disabled={scanning} onClick={startScan}>{scanning ? "Scanning…" : scanResult ? "Rescan" : "Start scan"}</button>
        <button className={`btn ${watchOn ? "on" : ""}`} onClick={() => setWatchOn(!watchOn)}>Watch mode {watchOn ? "ON" : "OFF"}</button>
        {watchOn && (
          <select style={{ width: 130 }} value={watchInterval} onChange={(e) => setWatchInterval(Number(e.target.value))}>
            <option value={15}>15 s</option><option value={30}>30 s</option><option value={60}>1 min</option><option value={300}>5 min</option>
          </select>
        )}
        <button className="btn" onClick={compareLast}>Compare last session</button>
        <button className={`btn ${fieldMode ? "on" : ""}`} onClick={() => setFieldMode(!fieldMode)}>Field mode</button>
        <button className="btn" onClick={() => setOpen(4)}>Export PDF evidence</button>
      </div>
      {scanProgress && <div className="notice">{scanProgress}</div>}
      <div className="notice">{notice}</div>
      {watchAlerts.length > 0 && <div className="notice">{watchAlerts.slice(0, 3).map((a) => `${a.time} ${a.level}: ${a.text}`).join(" · ")}</div>}

      {/* Section 1 */}
      <div className="sec">
        {sectionHead(1, "Session + Connection Setup", selectedIface ? `✓ ${selectedIface.name}` : "Not connected")}
        {open === 1 && (
          <div className="body">
            <div className="grid3">
              <label>Session name<input value={sessionName} onChange={(e) => setSessionName(e.target.value)} placeholder="Not set" /></label>
              <label>Area / location<input value={area} onChange={(e) => setArea(e.target.value)} placeholder="Not set" /></label>
              <label>Engineer<input value={engineer} onChange={(e) => setEngineer(e.target.value)} placeholder="Not set" /></label>
            </div>
            <div>
              <b className="small">Expected protocols on this network</b>
              <div className="chips">
                {[["bacnet-ip", "BACnet/IP"], ["modbus-tcp", "Modbus TCP"], ["modbus-rtu", "Modbus RTU"], ["bacnet-mstp", "BACnet MS/TP"]].map(([v, label]) => (
                  <button key={v} className={`chipBtn ${expected.includes(v) ? "on" : ""}`}
                    onClick={() => setExpected((x) => x.includes(v) ? x.filter((y) => y !== v) : [...x, v])}>{label}</button>
                ))}
              </div>
            </div>
            <div className="chips">
              <span className="small">Templates:</span>
              {["DHCP", "Static IP", "BACnet/IP", "Modbus TCP", "Modbus RTU", "BACnet MS/TP", "Raw Hex/ASCII"].map((t) => (
                <button key={t} className="chipBtn" onClick={() => applyTemplate(t)}>{t}</button>
              ))}
            </div>
            <div className="grid">
              <div className="card">
                <b className="t">IP network</b>
                <label>Interface
                  <select value={ifaceKey} onChange={(e) => {
                    const f = interfaces.find((i) => `${i.name}|${i.ipv4 ?? ""}` === e.target.value);
                    if (f) selectInterface(f);
                  }}>
                    {interfaces.length === 0 && <option value="">No interface detected</option>}
                    {interfaces.map((i) => <option key={`${i.name}|${i.ipv4 ?? ""}`} value={`${i.name}|${i.ipv4 ?? ""}`}>{interfaceLabel(i)}</option>)}
                  </select>
                </label>
                <div className="grid">
                  <label>Network profile
                    <select value={eth.profile} onChange={(e) => setEth({ ...eth, profile: e.target.value })}>
                      <option>Private</option><option>Public</option>
                    </select></label>
                  <label>Addressing
                    <select value={eth.mode} onChange={(e) => setEth({ ...eth, mode: e.target.value })}>
                      <option>DHCP</option><option>Static IP</option>
                    </select></label>
                </div>
                <div className="grid">
                  <label>Laptop IP<input value={eth.ip} onChange={(e) => setEth({ ...eth, ip: e.target.value })} /></label>
                  <label>Subnet mask / CIDR<input value={eth.cidr} onChange={(e) => setEth({ ...eth, cidr: e.target.value })} /></label>
                  <label>Gateway<input value={eth.gateway} onChange={(e) => setEth({ ...eth, gateway: e.target.value })} /></label>
                  <label>DNS (optional)<input value={eth.dns} onChange={(e) => setEth({ ...eth, dns: e.target.value })} /></label>
                  <label>Scan range<input value={eth.scan} onChange={(e) => setEth({ ...eth, scan: e.target.value })} /></label>
                  <label>BACnet/IP UDP port<input value={eth.bacnetPort} onChange={(e) => setEth({ ...eth, bacnetPort: e.target.value })} /></label>
                </div>
                {selectedIface?.warning && <div className="small">{selectedIface.warning}</div>}
                <div className="chips">
                  <button className="chipBtn" onClick={() => safeApply("plan")}>Test connection (dry-run)</button>
                  <button className="chipBtn" onClick={() => safeApply("execute")}>Apply connection settings</button>
                  <button className="chipBtn" onClick={() => safeApply("restore")}>Restore previous settings</button>
                </div>
                {safePlan && <div className="small">{safePlan.apply_steps.map((s) => s.label).join(" → ")} · {safePlan.conflict_detail}</div>}
              </div>
              <div className="card">
                <b className="t">Serial</b>
                <label>Port
                  <select value={ser.port} onChange={(e) => setSer({ ...ser, port: e.target.value })}>
                    <option value="">Select port…</option>
                    {serialPorts.map((p) => <option key={p.name} value={p.name}>{p.label}</option>)}
                  </select></label>
                <div className="grid">
                  <label>Protocol
                    <select value={ser.protocol} onChange={(e) => setSer({ ...ser, protocol: e.target.value })}>
                      <option>Auto-detect</option><option>Modbus RTU</option><option>BACnet MS/TP</option><option>Raw Hex/ASCII</option>
                    </select></label>
                  <label>Mode
                    <select value={ser.mode} onChange={(e) => setSer({ ...ser, mode: e.target.value })}>
                      <option>Listen-only</option><option>Active-read</option>
                    </select></label>
                  <label>Baud rate<input value={ser.baud} onChange={(e) => setSer({ ...ser, baud: e.target.value })} /></label>
                  <label>Format (data/parity/stop)<input value={ser.format} onChange={(e) => setSer({ ...ser, format: e.target.value })} /></label>
                  <label>Slave / MAC range<input value={ser.range} onChange={(e) => setSer({ ...ser, range: e.target.value })} /></label>
                </div>
                <div className="chips">
                  <button className="chipBtn" onClick={async () => {
                    try { const list = await invoke<SerialPortInfo[]>("serial_ports"); setSerialPorts(list); setNotice(list.length ? `${list.length} serial port(s) detected.` : "No serial port detected."); }
                    catch { setNotice("Serial enumeration needs the desktop app."); }
                  }}>Refresh ports</button>
                  <button className="chipBtn primary" onClick={toggleCapture}>{captureRunning ? "Stop capture" : "Start capture"}</button>
                </div>
                <div className="small">{ser.mode === "Listen-only" ? "Listen-only: passive, never transmits." : "Active-read: read-only polls only."}</div>
                {driver && (
                  <div className="small" style={{ marginTop: 8 }}>
                    Passive capture driver ({driver.driver_name}): {driver.detected ? "detected" : "not detected"} · {driver.passive_note}{" "}
                    <button className="linkBtn" onClick={() => setShowDriverGuide(!showDriverGuide)}>{showDriverGuide ? "Hide guide" : "Install guide"}</button>
                    {showDriverGuide && <div>{driver.install_guide.map((g, i) => <div key={i}>{i + 1}. {g}</div>)}<div>{driver.permission_note}</div></div>}
                  </div>
                )}
              </div>
            </div>
            <div className="card">
              <b className="t">My saved presets</b>
              <div className="chips">
                {presets.length === 0 && <span className="small">None yet.</span>}
                {presets.map((p) => (
                  <button key={p.name} className="chipBtn" onClick={() => { setEth(p.eth); setSer(p.ser); setNotice(`Preset applied: ${p.name}`); }}>{p.name}</button>
                ))}
              </div>
              <div className="chips">
                <input style={{ width: 200 }} value={presetName} onChange={(e) => setPresetName(e.target.value)} placeholder="Preset name" />
                <button className="chipBtn" onClick={() => {
                  if (!presetName.trim()) { setNotice("Name the preset first."); return; }
                  const next = [...presets.filter((p) => p.name !== presetName.trim()), { name: presetName.trim(), eth, ser }];
                  setPresets(next); localStorage.setItem("basnet-presets", JSON.stringify(next)); setPresetName("");
                }}>Save current as preset</button>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Section 2 */}
      <div className="sec">
        {sectionHead(2, "Health Index + Topology", healthBadge)}
        {open === 2 && (
          <div className="body">
            {!hasEvidence && <div className="card">No scan yet. Select an interface in Section 1, then start scan. Results show only devices actually found.</div>}
            {hasEvidence && (
              <>
                <div className="healthBox">
                  <div className="score">{displayHealth ?? "—"}</div>
                  <div className="grow">
                    <div><b>{analysis?.health.label ?? ""}</b> <span className="small">
                      IP Network {analysis?.health.ip_score ?? "—"} · Serial RS-485 {analysis?.health.serial_score ?? "—"}
                      {analysis ? ` · Confidence ${analysis.health.confidence} ${analysis.health.confidence_percent}%` : ""}
                    </span></div>
                    {(analysis?.health.deductions ?? []).map((d) => (
                      <div key={d.id} className="kv"><span>{d.label} — {d.evidence}</span><b>−{d.points}</b></div>
                    ))}
                    {analysis && analysis.health.deductions.length === 0 && <div className="small">No deductions from current evidence.</div>}
                    {analysis && <div className="small">
                      Avg {analysis.health.parameters.avg_latency_ms?.toFixed(0) ?? "—"} ms · jitter {analysis.health.parameters.jitter_ms?.toFixed(0) ?? "—"} ms ·
                      loss {analysis.health.parameters.loss_percent?.toFixed(0) ?? "—"}% · CRC {analysis.health.parameters.crc_errors} ·
                      timeouts {analysis.health.parameters.timeouts} · bus load {analysis.health.parameters.bus_load_percent.toFixed(0)}%
                    </div>}
                  </div>
                </div>

                {topology && (
                  <div className="chips">
                    <b className="small">Detected topology</b>
                    {["star", "ring", "bus", "tree"].map((k) => (
                      <span key={k} className={`chipBtn ${topology.kind === k ? "on" : ""}`} style={topology.supported.includes(k) || topology.kind === k ? {} : { opacity: 0.38 }}>
                        {k[0].toUpperCase() + k.slice(1)}{topology.kind === k ? " — likely" : ""}
                      </span>
                    ))}
                    <span className="small">Confidence {topology.confidence} · {topology.why}</span>
                  </div>
                )}

                <div className="chips">
                  {nodeFilters.map((f) => (
                    <button key={f} className={`chipBtn ${filter === f ? "on" : ""}`} onClick={() => setFilter(f)}>{filterLabel[f]}</button>
                  ))}
                  <span className="small">{nodes.length} device(s) · drag balloons to match site layout</span>
                </div>

                <div className="map" ref={mapRef}>
                  <div className="zone zoneEth"><span>IP NETWORK{eth.scan ? ` · ${eth.scan}` : ""}</span></div>
                  <div className="zone zoneSer"><span>RS-485 SERIAL{serialStats ? ` · ${serialStats.label}` : " · not connected"}</span></div>
                  <svg className="links">
                    {visibleNodes.filter((n) => n.zone === "ip").map((n) => {
                      const center = nodes.find((x) => x.ip && x.ip === (topology?.center ?? eth.gateway));
                      if (!center || center.id === n.id) return null;
                      const a = posOf(center, 0); const b = posOf(n, 0);
                      const confirmed = snmpResult && (n.ip === snmpResult.ip);
                      return <line key={n.id} x1={`${a.x}%`} y1={`${a.y}%`} x2={`${b.x}%`} y2={`${b.y}%`}
                        stroke={n.health < 40 ? "#ef4444" : "#38bdf8"} strokeWidth="2"
                        strokeDasharray={confirmed ? "" : "5 4"} opacity="0.7" />;
                    })}
                    {visibleNodes.filter((n) => n.zone === "serial").map((n) => {
                      const b = posOf(n, 0);
                      return <line key={n.id} x1="8%" y1="86%" x2={`${b.x}%`} y2={`${b.y}%`} stroke="#f59e0b" strokeWidth="2" opacity="0.6" />;
                    })}
                  </svg>
                  {visibleNodes.map((n, i) => {
                    const p = posOf(n, i);
                    return (
                      <div key={n.id} className={`node ${n.health < 40 ? "bad" : n.health < 65 ? "warn" : ""} ${device?.id === n.id ? "sel" : ""}`}
                        style={{ left: `${p.x}%`, top: `${p.y}%`, cursor: "grab", touchAction: "none" }}
                        onPointerDown={(e) => dragNode(e, n)}>
                        <b>{n.name}</b>{n.sub}<br />♥ {n.health}
                      </div>
                    );
                  })}
                </div>

                {device && (
                  <div className="grid">
                    <div className="card">
                      <b className="t">{device.name} · ♥ {device.health}</b>
                      {device.scan ? (
                        <div>
                          <div className="kv"><span>IP</span><b>{device.scan.ip}</b></div>
                          <div className="kv"><span>MAC</span><b>{device.scan.mac ?? "not confirmed"}</b></div>
                          <div className="kv"><span>Producer</span><b>{device.scan.vendor ?? "not confirmed"}</b></div>
                          <div className="kv"><span>Hostname</span><b>{device.scan.hostname ?? "—"}</b></div>
                          <div className="kv"><span>Services</span><b>{device.scan.open_ports.length ? `TCP ${device.scan.open_ports.join("/")}` : "—"}{device.scan.web_title ? ` · ${device.scan.web_title}` : ""}</b></div>
                          <div className="kv"><span>Protocol identity</span><b>{
                            device.scan.bacnet ? `BACnet instance ${device.scan.bacnet.instance}${device.scan.bacnet.model_name ? ` · ${device.scan.bacnet.model_name}` : ""}${device.scan.bacnet.firmware_revision ? ` · fw ${device.scan.bacnet.firmware_revision}` : ""}` :
                            device.scan.modbus ? `Modbus TCP unit ${device.scan.modbus.unit_id}${device.scan.modbus.product_name ? ` · ${device.scan.modbus.product_name}` : ""}` :
                            "not confirmed"}</b></div>
                          <div className="kv"><span>Link</span><b>{snmpResult && device.ip === snmpResult.ip ? "SNMP-confirmed" : "inferred"}</b></div>
                        </div>
                      ) : <div className="small">{device.detail || device.sub}</div>}
                    </div>
                    <div className="card">
                      <div className="chips" style={{ marginTop: 0 }}>
                        <button className={`chipBtn ${action === "ping" ? "on" : ""}`} disabled={!device.ip} title={device.ip ? "" : "Serial-only device has no IP"} onClick={() => setAction("ping")}>Ping</button>
                        <button className={`chipBtn ${action === "web" ? "on" : ""}`} disabled={!device.webUrl} title={device.webUrl ? "" : "No web service detected"} onClick={() => setAction("web")}>Open web UI</button>
                        <button className={`chipBtn ${action === "read" ? "on" : ""}`} onClick={() => setAction("read")}>Read live values</button>
                        <button className={`chipBtn ${action === "note" ? "on" : ""}`} onClick={() => setAction("note")}>Add note/photo</button>
                      </div>
                      {!action && <div className="small">Choose an action — its controls appear here only.</div>}
                      {action === "ping" && (
                        <div>
                          <button className="chipBtn" onClick={() => { setPinging(!pinging); if (!pinging) setPingSamples([]); }}>{pinging ? "Stop ping" : "Start ping"}</button>
                          {pingSamples.length > 0 && <div className="small" style={{ marginTop: 8 }}>
                            Sent {pingStats().sent} · loss {pingStats().loss}% · avg {pingStats().avg?.toFixed(1) ?? "—"} ms ·
                            jitter {pingStats().jitter?.toFixed(1) ?? "—"} ms · min/max {pingStats().min?.toFixed(1) ?? "—"}/{pingStats().max?.toFixed(1) ?? "—"} ms
                          </div>}
                        </div>
                      )}
                      {action === "web" && device.webUrl && (
                        <div className="chips">
                          <span className="mono">{device.webUrl}</span>
                          <button className="chipBtn" onClick={async () => {
                            try { setNotice(await invoke<string>("open_web_ui", { url: device.webUrl })); logTimeline([`Opened web UI ${device.webUrl}`]); }
                            catch (err) { setNotice(String(err)); }
                          }}>Open in browser</button>
                          <button className="chipBtn" onClick={() => navigator.clipboard?.writeText(device.webUrl!)}>Copy URL</button>
                        </div>
                      )}
                      {action === "read" && (
                        <div>
                          <div className="grid">
                            <label>Protocol
                              <select value={liveCfg.protocol} onChange={(e) => setLiveCfg({ ...liveCfg, protocol: e.target.value })}>
                                <option value="">Select…</option>
                                <option value="bacnet">BACnet/IP</option>
                                <option value="modbus-tcp">Modbus TCP</option>
                                <option value="modbus-rtu">Modbus RTU</option>
                              </select></label>
                            <label>Label<input value={liveCfg.label} onChange={(e) => setLiveCfg({ ...liveCfg, label: e.target.value })} placeholder="Your label" /></label>
                            {liveCfg.protocol === "bacnet" && <>
                              <label>Object type<input value={liveCfg.objectType} onChange={(e) => setLiveCfg({ ...liveCfg, objectType: e.target.value })} /></label>
                              <label>Object instance<input value={liveCfg.instance} onChange={(e) => setLiveCfg({ ...liveCfg, instance: e.target.value })} /></label>
                            </>}
                            {liveCfg.protocol.startsWith("modbus") && <>
                              <label>Unit / slave<input value={liveCfg.unit} onChange={(e) => setLiveCfg({ ...liveCfg, unit: e.target.value })} /></label>
                              <label>Register address<input value={liveCfg.address} onChange={(e) => setLiveCfg({ ...liveCfg, address: e.target.value })} /></label>
                              <label>Quantity<input value={liveCfg.quantity} onChange={(e) => setLiveCfg({ ...liveCfg, quantity: e.target.value })} /></label>
                              <label>Data type
                                <select value={liveCfg.dataType} onChange={(e) => setLiveCfg({ ...liveCfg, dataType: e.target.value })}>
                                  <option>u16</option><option>i16</option><option>u32</option><option>i32</option><option>f32</option>
                                </select></label>
                              <label>Scale<input value={liveCfg.scale} onChange={(e) => setLiveCfg({ ...liveCfg, scale: e.target.value })} placeholder="1" /></label>
                              <label>Offset<input value={liveCfg.offset} onChange={(e) => setLiveCfg({ ...liveCfg, offset: e.target.value })} placeholder="0" /></label>
                              <label>Unit label<input value={liveCfg.unitLabel} onChange={(e) => setLiveCfg({ ...liveCfg, unitLabel: e.target.value })} /></label>
                            </>}
                          </div>
                          <div className="chips">
                            <button className="chipBtn" onClick={readLiveValue}>Read once</button>
                            <button className={`chipBtn ${liveAuto ? "on" : ""}`} onClick={() => setLiveAuto(!liveAuto)}>Auto-refresh {liveAuto ? "ON" : "OFF"}</button>
                            {liveValue && <button className="chipBtn" onClick={() => {
                              const s = `${clock.time} · ${device.name} · ${liveValue.label} = ${liveValue.value} ${liveValue.unit}`;
                              setValueSnapshots((v) => [...v, s]); logTimeline([s]);
                            }}>Snapshot to evidence</button>}
                          </div>
                          {liveValue && <div><b>{liveValue.label}: {liveValue.value} {liveValue.unit}</b><div className="small">{liveValue.status} · {liveValue.raw}</div></div>}
                        </div>
                      )}
                      {action === "note" && (
                        <div>
                          <div className="grid">
                            <label>Tag
                              <select value={noteTag} onChange={(e) => setNoteTag(e.target.value)}>
                                <option>Observation</option><option>Fault found</option><option>Fixed</option><option>Follow-up</option>
                              </select></label>
                            <label>Note<input value={note} onChange={(e) => setNote(e.target.value)} /></label>
                          </div>
                          <div className="chips">
                            <button className="chipBtn" onClick={() => addNote()}>Add note</button>
                            <label className="chipBtn fileBtn">Attach photo
                              <input type="file" accept="image/*" style={{ display: "none" }}
                                onChange={(e) => { const f = e.target.files?.[0]; if (f) addNote(f); }} />
                            </label>
                          </div>
                        </div>
                      )}
                    </div>
                  </div>
                )}

                <div className="card">
                  <b className="t">Troubleshooter tools</b>
                  <div className="chips" style={{ marginTop: 0 }}>
                    <button className={`chipBtn ${tool === "duplicate" ? "on" : ""}`} disabled={!scanResult} title={scanResult ? "" : "Run a scan first"} onClick={() => runTool("duplicate")}>Duplicate IP</button>
                    <button className={`chipBtn ${tool === "dhcp" ? "on" : ""}`} onClick={() => runTool("dhcp")}>Rogue DHCP</button>
                    <button className={`chipBtn ${tool === "freeip" ? "on" : ""}`} disabled={!eth.scan} title={eth.scan ? "" : "Select an interface first"} onClick={() => runTool("freeip")}>Free IP finder</button>
                    <button className={`chipBtn ${tool === "bacnet" ? "on" : ""}`} onClick={() => runTool("bacnet")}>BACnet discovery</button>
                    <button className={`chipBtn ${tool === "modbus" ? "on" : ""}`} disabled={!device?.ip} title={device?.ip ? "" : "Select an IP device first"} onClick={() => setTool("modbus")}>Modbus unit scan</button>
                    <button className={`chipBtn ${tool === "gateway" ? "on" : ""}`} onClick={() => setTool("gateway")}>Gateway / DNS test</button>
                    <button className={`chipBtn ${tool === "snmp" ? "on" : ""}`} disabled={!device?.ip} title={device?.ip ? "" : "Select the switch/gateway first"} onClick={() => setTool("snmp")}>Switch SNMP/LLDP</button>
                  </div>
                  {tool === "modbus" && (
                    <div className="chips">
                      <span className="small">Units</span>
                      <input style={{ width: 70 }} value={modbusFrom} onChange={(e) => setModbusFrom(e.target.value)} />
                      <span className="small">to</span>
                      <input style={{ width: 70 }} value={modbusTo} onChange={(e) => setModbusTo(e.target.value)} />
                      <button className="chipBtn" disabled={toolBusy} onClick={() => runTool("modbus")}>Run scan on {device?.ip}</button>
                    </div>
                  )}
                  {tool === "gateway" && (
                    <div className="chips">
                      <input style={{ width: 220 }} value={dnsName} onChange={(e) => setDnsName(e.target.value)} placeholder="Name to resolve (optional)" />
                      <button className="chipBtn" disabled={toolBusy} onClick={() => runTool("gateway")}>Run test</button>
                    </div>
                  )}
                  {tool === "snmp" && (
                    <div className="chips">
                      <input style={{ width: 220 }} value={snmpCommunity} onChange={(e) => setSnmpCommunity(e.target.value)} placeholder="SNMP read community" />
                      <button className="chipBtn" disabled={toolBusy || !snmpCommunity.trim()} onClick={() => runTool("snmp")}>Probe {device?.ip}</button>
                    </div>
                  )}
                  {toolBusy && <div className="small">Running…</div>}
                  {toolResult && <div className="small" style={{ whiteSpace: "pre-line" }}>{toolResult}</div>}
                </div>

                {snapshots.length > 1 && (
                  <div className="card">
                    <b className="t">Session replay</b>
                    <input type="range" min={0} max={100} value={replay} onChange={(e) => setReplay(Number(e.target.value))} />
                    {snap && <div className="small">{snap.time} · health {snap.health} · IP {snap.ip ?? "—"} · Serial {snap.serial ?? "—"} · {snap.devices} devices · {snap.errors} errors</div>}
                  </div>
                )}
              </>
            )}
          </div>
        )}
      </div>

      {/* Section 3 */}
      <div className="sec">
        {sectionHead(3, "Capture Frames + Troubleshooter Advisor", captureRunning ? `● LIVE · ${errorCount} errors` : `${errorCount} errors`)}
        {open === 3 && (
          <div className="body">
            <div className="chips" style={{ marginTop: 0 }}>
              <button className="chipBtn" onClick={toggleCapture}>{captureRunning ? "Stop capture" : "Start capture"}</button>
              <button className={`chipBtn ${frameFilter === "all" ? "on" : ""}`} onClick={() => setFrameFilter("all")}>All</button>
              <button className={`chipBtn ${frameFilter === "errors" ? "on" : ""}`} onClick={() => setFrameFilter("errors")}>Errors</button>
              {frameProtocols.map((f) => (
                <button key={f} className={`chipBtn ${frameFilter === f ? "on" : ""}`} onClick={() => setFrameFilter(f)}>
                  {f === "arp" ? "ARP" : f === "bacnet" ? "BACnet/IP" : f === "modbus" ? "Modbus" : f === "mstp" ? "BACnet MS/TP" : f}
                </button>
              ))}
              <button className={`chipBtn ${followLive ? "on" : ""}`} onClick={() => setFollowLive(!followLive)}>Follow live</button>
              <span className="small">{allFrames.length} observations/frames · {errorCount} errors · ☆ {bookmarks.size}</span>
              <button className="chipBtn" disabled={!liveFrames.length} title={liveFrames.length ? "" : "Capture serial frames first"} onClick={async () => {
                try { setNotice(await invoke<string>("export_pcapng", { filename: baseName })); }
                catch (err) { setNotice(String(err)); }
              }}>Export .pcapng</button>
              <label className="chipBtn fileBtn">Import .pcap/.pcapng
                <input type="file" accept=".pcap,.pcapng" style={{ display: "none" }} onChange={async (e) => {
                  const file = e.target.files?.[0]; if (!file) return;
                  try {
                    const result = await invoke<ImportResult>("import_capture", {
                      fileName: file.name, dataBase64: await fileToBase64(file),
                      utcOffsetMin: -new Date().getTimezoneOffset(),
                    });
                    setImportedFrames(result.frames); setLoadedFrames(null);
                    logTimeline([result.summary]); setNotice(result.summary);
                  } catch (err) { setNotice(`Import failed: ${String(err)}`); }
                }} />
              </label>
            </div>
            {visibleFrames.length === 0 && <div className="card">No frames yet. Run a scan, start serial capture, or import a capture file.</div>}
            <div>
              {visibleFrames.slice(0, followLive ? 100 : 300).map((f) => (
                <div key={f.group_key} className={`frame ${selectedFrame?.group_key === f.group_key ? "selFrame" : ""}`}
                  onClick={() => setSelectedFrame(selectedFrame?.group_key === f.group_key ? null : f)}>
                  <span>{frameTime(f.last_ms)}</span>
                  <span><b className={f.error ? "err" : ""}>{f.protocol}</b> {f.summary}{f.count > 1 ? ` ×${f.count}` : ""}</span>
                  <button className="star" title="Bookmark as PDF evidence" onClick={(e) => {
                    e.stopPropagation();
                    setBookmarks((b) => { const n = new Set(b); if (n.has(f.group_key)) n.delete(f.group_key); else n.add(f.group_key); return n; });
                  }}>{bookmarks.has(f.group_key) ? "★" : "☆"}</button>
                </div>
              ))}
            </div>
            {selectedFrame && (
              <div className="card">
                <div>{selectedFrame.decode}</div>
                <div className="mono">Raw hex: {selectedFrame.hex}</div>
                <div className="small">{selectedFrame.explain}</div>
              </div>
            )}
            <div className="card">
              <b className="t">Troubleshooter advisor</b>
              {advisorItems.length === 0 && <div className="small">{hasEvidence ? "No advisor items from current evidence." : "Advisor appears after a scan or capture."}</div>}
              {advisorItems.map((a) => (
                <div key={a.id} className="check">
                  <input type="checkbox" checked={checked.has(a.id)} onChange={() =>
                    setChecked((c) => { const n = new Set(c); if (n.has(a.id)) n.delete(a.id); else n.add(a.id); return n; })} />
                  <div className="grow">
                    <span className={a.priority === "CRITICAL" ? "crit" : a.priority === "HIGH" ? "high" : ""}>{a.priority}</span>{" "}
                    <b>{a.title}</b> <span className="small">(+{a.gain} health)</span>
                    <div className="small">Evidence: {a.evidence}</div>
                    <div className="small">Likely causes: {a.causes.join(" · ")}</div>
                    <ol className="small" style={{ margin: "4px 0", paddingLeft: 18 }}>
                      {a.checks.map((c, i) => <li key={i}>{c}</li>)}
                    </ol>
                    <button className="linkBtn" onClick={() => {
                      const reason = window.prompt("Dismiss reason (recorded in evidence):");
                      if (reason) { setDismissed((d) => ({ ...d, [a.id]: reason })); logTimeline([`Advisor dismissed ${a.id}: ${reason}`]); }
                    }}>Not applicable / dismiss</button>
                  </div>
                </div>
              ))}
              {Object.keys(dismissed).length > 0 && <div className="small">Dismissed: {Object.entries(dismissed).map(([k, v]) => `${k} (${v})`).join(" · ")}</div>}
              {advisorItems.length > 0 && (
                <div className="chips">
                  <button className="chipBtn" disabled={retesting} onClick={retestChecked}>{retesting ? "Retesting…" : "Retest ticked items"}</button>
                  <button className="chipBtn" onClick={() => setOpen(4)}>Continue to PDF evidence</button>
                </div>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Section 4 */}
      <div className="sec">
        {sectionHead(4, "PDF Evidence + Sessions", evidenceInfo ? `${evidenceInfo.percent}%` : "—")}
        {open === 4 && (
          <div className="body">
            <div className="pages">
              <div className="page"><b>1 · Cover</b>Health {displayHealth ?? "—"}<br />Summary<br />{clock.tzLabel}<br />QR hash verify</div>
              <div className="page"><b>2 · Health</b>Deduction waterfall<br />Topology diagram</div>
              <div className="page"><b>3 · Inventory</b>{nodes.length} devices<br />IP/MAC/producer</div>
              <div className="page"><b>4 · Evidence</b>Bookmarked frames ★{bookmarks.size}<br />Advisor checklist</div>
              <div className="page"><b>5 · Sign-off</b>Timeline<br />{signed ? "Signed" : "Signature missing"}</div>
            </div>
            <div className="grid">
              <div className="card">
                <b className="t">Report</b>
                <div className="chips" style={{ marginTop: 0 }}>
                  {["BeforeFix", "AfterFix", "Handover", "Incident", "RoutineCheck"].map((r) => (
                    <button key={r} className={`chipBtn ${reportType === r ? "on" : ""}`} onClick={() => setReportType(r)}>{r}</button>
                  ))}
                </div>
                <div className="mono">{baseName}.pdf / .basnet / .pcapng / .csv</div>
                {evidenceInfo && <div className="small">SHA-256 {evidenceInfo.sha256.slice(0, 16)}…</div>}
                <div className="chips">
                  {Object.keys(include).map((k) => (
                    <button key={k} className={`chipBtn ${include[k] ? "on" : ""}`}
                      onClick={() => setInclude({ ...include, [k]: !include[k] })}>{include[k] ? "✓ " : ""}{k}</button>
                  ))}
                </div>
                {evidenceInfo && evidenceInfo.missing.length > 0 &&
                  <div className="small" style={{ color: "#fbbf24" }}>Missing: {evidenceInfo.missing.join(", ")}</div>}
                <div className="chips">
                  <button className="chipBtn primary" onClick={exportEvidence}>Export evidence bundle</button>
                  <button className="chipBtn" onClick={saveSessionNow}>Save session</button>
                </div>
                {bundle && <div className="small">Bundle: {bundle.zip}</div>}
              </div>
              <div className="card">
                <b className="t">Notes + photo evidence</b>
                <div className="grid">
                  <label>Tag
                    <select value={noteTag} onChange={(e) => setNoteTag(e.target.value)}>
                      <option>Observation</option><option>Fault found</option><option>Fixed</option><option>Follow-up</option>
                    </select></label>
                  <label>Note<input value={note} onChange={(e) => setNote(e.target.value)} /></label>
                </div>
                <div className="chips">
                  <button className="chipBtn" onClick={() => addNote(undefined, "General")}>Add note</button>
                  <label className="chipBtn fileBtn">Attach photo
                    <input type="file" accept="image/*" style={{ display: "none" }}
                      onChange={(e) => { const f = e.target.files?.[0]; if (f) addNote(f, "General"); }} />
                  </label>
                  <span className="small">{notes.length} note(s)</span>
                </div>
                <b className="t" style={{ marginTop: 10 }}>Engineer sign-off</b>
                <canvas ref={sigRef} className="sig" width={600} height={220}
                  onPointerDown={(e) => {
                    if (e.pointerType === "mouse" && e.button !== 0) return;
                    drawing.current = true;
                    (e.target as HTMLCanvasElement).setPointerCapture(e.pointerId);
                    const p = sigPoint(e);
                    currentStroke.current = [[p.x, p.y]];
                    const ctx = sigRef.current!.getContext("2d")!;
                    ctx.lineWidth = 3; ctx.lineCap = "round"; ctx.strokeStyle = "#0f172a";
                    ctx.beginPath(); ctx.moveTo(p.px, p.py);
                  }}
                  onPointerMove={(e) => {
                    if (!drawing.current) return;
                    const p = sigPoint(e);
                    currentStroke.current.push([p.x, p.y]);
                    const ctx = sigRef.current!.getContext("2d")!;
                    ctx.lineTo(p.px, p.py); ctx.stroke();
                  }}
                  onPointerUp={() => {
                    if (!drawing.current) return;
                    drawing.current = false;
                    // Snapshot before clearing: React may run the updater
                    // after this handler, so it must not read the ref.
                    const stroke = currentStroke.current;
                    currentStroke.current = [];
                    if (stroke.length > 1) {
                      setSigStrokes((s) => [...s, stroke]);
                      setSigned(true);
                    }
                  }}
                  onPointerCancel={() => { drawing.current = false; currentStroke.current = []; }}
                />
                <div className="small">Hold left-click / touch and drag to sign. Hover draws nothing.</div>
                <div className="chips">
                  <button className="chipBtn" onClick={() => {
                    const c = sigRef.current; if (c) c.getContext("2d")!.clearRect(0, 0, c.width, c.height);
                    setSigStrokes([]); setSigImage(null); setSigned(false);
                  }}>Clear</button>
                  <label className="chipBtn fileBtn">Upload signature
                    <input type="file" accept="image/*" style={{ display: "none" }} onChange={async (e) => {
                      const f = e.target.files?.[0]; if (!f) return;
                      const thumb = await fileToThumb(f, 600).catch(() => null);
                      if (thumb) { setSigImage(thumb); setSigned(true); }
                    }} />
                  </label>
                  {signed && <span className="small">Signed{engineer ? ` by ${engineer}` : ""} · {clock.date} {clock.time} {clock.tzLabel}</span>}
                </div>
              </div>
            </div>
            <div className="card">
              <b className="t">Session library</b>
              {library.length === 0 && <div className="small">No saved sessions yet.</div>}
              {library.map((x) => (
                <div key={x.path} className="kv">
                  <span>#{String(x.number).padStart(3, "0")} {x.name || "Not set"} · {x.area || "—"} · ♥ {x.health} · {new Date(x.updated_utc_ms).toLocaleString()}</span>
                  <span>
                    <button className="linkBtn" onClick={() => openSession(x.path)}>Open</button>
                    <button className="linkBtn" onClick={async () => {
                      try {
                        const r = await invoke<CompareResult>("session_compare", { oldPath: x.path, current: buildSessionData() });
                        setCompareResult(r); setNotice(`Compare: ${r.summary}`);
                      } catch (err) { setNotice(String(err)); }
                    }}>Compare</button>
                  </span>
                </div>
              ))}
              {trendLib.length > 1 && <div className="small">Health trend: {trendLib.map((t) => t.health).join(" → ")}</div>}
              {compareResult && <div className="small">
                {compareResult.summary}
                {compareResult.new_devices.length > 0 && <div>New: {compareResult.new_devices.join(", ")}</div>}
                {compareResult.disappeared.length > 0 && <div>Disappeared: {compareResult.disappeared.join(", ")}</div>}
                {compareResult.changed.length > 0 && <div>Changed: {compareResult.changed.join(", ")}</div>}
                {compareResult.ip_changed.length > 0 && <div>IP changed: {compareResult.ip_changed.join(", ")}</div>}
              </div>}
              <div className="chips">
                <button className="chipBtn" onClick={refreshLibrary}>Refresh library</button>
                <button className="chipBtn" onClick={() => {
                  setScanResult(null); setSerialStats(null); setLiveFrames([]); setImportedFrames([]);
                  setLoadedDevices(null); setLoadedFrames(null); setLoadedHealth(null);
                  setAnalysis(null); setTopology(null); setPositions({}); setBookmarks(new Set());
                  setChecked(new Set()); setDismissed({}); setResolvedIds([]); setNotes([]);
                  setTimelineLog([]); setSigned(false); setSigStrokes([]); setSigImage(null);
                  setSessionLive(true); sessionCreated.current = Date.now();
                  invoke<number>("session_next_number").then((n) => setSessionNumber(Math.max(1, n))).catch(() => {});
                  setNotice("New blank session. Select an interface, then start scan.");
                  setOpen(1);
                }}>New session</button>
              </div>
            </div>
          </div>
        )}
      </div>

      <footer className="small">
        Read-only troubleshooter · serial listen-only by default · live values read-only · no write/command tools ·
        topology links inferred unless SNMP/LLDP confirms · health is a comparison index, not an absolute standard.
      </footer>
    </div>
  );
}
