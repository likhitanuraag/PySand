import { useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  BookmarkPlus,
  Box,
  Camera,
  Cpu,
  DownloadCloud,
  FileCode2,
  FileDown,
  FlaskConical,
  FolderOpen,
  Gauge,
  HardDrive,
  Loader2,
  MonitorPlay,
  Network,
  Package,
  Palette,
  Pause,
  Play,
  RotateCcw,
  Save,
  Shield,
  ShieldAlert,
  SlidersHorizontal,
  Square,
  Terminal,
  Trash2,
  Wifi,
} from "lucide-react";
import {
  bootstrapVmImage,
  captureGuiWindow,
  checkVmReadiness,
  closeSandboxTerminal,
  createPysexeCapsule,
  createSandboxFolder,
  createSandboxSnapshot,
  deleteSandboxPath,
  dumpMemorySnapshot,
  exportCreatedZip,
  exportPcap,
  focusGuiWindow,
  getComputeMetrics,
  getHostHardwareBridgeStatus,
  getHostWifiBridgeStatus,
  getSystemCapabilities,
  inspectHostPaths,
  inspectProcessMemory,
  inspectUploadedFiles,
  installSandboxPipPackages,
  listSandboxFiles,
  listSandboxPipPackages,
  listSandboxSnapshots,
  loadPysexeCapsule,
  materializeStagedFiles,
  openSandboxTerminal,
  pauseSandbox,
  pickFilesOrFolder,
  pickPysexeOpenPath,
  pickPysexeSavePath,
  pickSavePath,
  previewSandboxFile,
  previewStagedFile,
  pullSandboxFile,
  pushFilesToSandbox,
  renameSandboxPath,
  rerunSandbox,
  resizeSandboxTerminal,
  restorePysexeSnapshot,
  restoreSandboxSnapshot,
  resumeSandbox,
  runSandboxShell,
  saveBase64File,
  saveTextFile,
  scanProcessMemory,
  sendSandboxStdin,
  sendSandboxTerminalInput,
  setHostHardwareBridge,
  setHostWifiBridge,
  setLiveNetworkPolicy,
  startSandbox,
  stopAndWipeSandbox,
  subscribeDragDrop,
  subscribeSandboxEvents,
  takePendingPysexeOpens,
  updatePysexeCapsule,
  writeSandboxFile,
  writeSandboxFileB64,
  type StagedUploadFile,
} from "./api/sandbox";
import { ConsoleWorkspace, type SandboxTerminalTab } from "./components/ConsoleWorkspace";
import { DropZone } from "./components/DropZone";
import { FileExplorer } from "./components/FileExplorer";
import { FileViewerTab, type OpenEditorTab } from "./components/FileViewerTab";
import { MemoryInspector } from "./components/MemoryInspector";
import { MetricsPane } from "./components/MetricsPane";
import { NetworkInspector } from "./components/NetworkInspector";
import { PreviewPane } from "./components/PreviewPane";
import { PysexeModal } from "./components/PysexeModal";
import {
  PYSAND_THEMES,
  THEME_STORAGE_KEY,
  applyThemeToDocument,
  getThemeById,
  loadSavedThemeId,
  type ThemeId,
} from "./themes";
import type {
  ComputeMetrics,
  ConsoleLine,
  EngineMode,
  FileContentPreview,
  FsEvent,
  GuiWindowInfo,
  HostHardwareBridgeStatus,
  HostWifiBridgeStatus,
  HttpTrafficEvent,
  MemorySnapshot,
  NetworkPolicy,
  PacketEvent,
  PipPackageInfo,
  PreflightReport,
  PysexeConfig,
  PysexeLoadResponse,
  PysexeManifest,
  PysexeSaveResult,
  PysexeStateSnapshot,
  SandboxFileEntry,
  SandboxPhase,
  SandboxSnapshotInfo,
  SessionPreset,
  SessionStatus,
  SinkholeRule,
  SystemCapabilities,
  VmReadiness,
} from "./types";

const PRESETS_STORAGE_KEY = "pysand.presets.v1";

function loadSavedPresets(): SessionPreset[] {
  try {
    const raw = localStorage.getItem(PRESETS_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

type TabId = "console" | "files" | "preview" | "metrics" | "network" | "memory" | "events";

function b64ToByteArray(b64: string): number[] {
  const bin = atob(b64);
  const arr = new Array<number>(bin.length);
  for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
  return arr;
}

function textToByteArray(text: string): number[] {
  return Array.from(new TextEncoder().encode(text));
}

function bytesToBase64(bytes: number[]): string {
  const u8 = new Uint8Array(bytes);
  let bin = "";
  const chunk = 8192;
  for (let i = 0; i < u8.length; i += chunk) {
    bin += String.fromCharCode(...u8.subarray(i, i + chunk));
  }
  return btoa(bin);
}

const TRANSITION_PHASES: ReadonlySet<SandboxPhase> = new Set([
  "booting_vm",
  "pushing_files",
  "starting",
  "installing_deps",
  "locking_network",
]);

function parseEnvVarsText(raw: string): [string, string][] {
  const pairs: [string, string][] = [];
  for (const line of raw.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const eq = trimmed.indexOf("=");
    if (eq > 0) {
      pairs.push([trimmed.slice(0, eq).trim(), trimmed.slice(eq + 1)]);
    }
  }
  return pairs;
}

function parseSystemPackagesText(raw: string): string[] {
  return Array.from(
    new Set(
      raw
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean),
    ),
  );
}

function parseSinkholeRulesText(raw: string): SinkholeRule[] {
  const rules: SinkholeRule[] = [];
  for (const line of raw.split(/\r?\n|;/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const eqIdx = trimmed.indexOf("=");
    if (eqIdx < 0) {
      rules.push({ domain: trimmed, statusCode: 200, body: '{"sinkholed":true}' });
      continue;
    }
    const domain = trimmed.slice(0, eqIdx).trim();
    const rhs = trimmed.slice(eqIdx + 1).trim();
    const colonMatch = rhs.match(/^(\d{3}):([\s\S]*)$/);
    if (colonMatch) {
      rules.push({
        domain,
        statusCode: Number(colonMatch[1]),
        body: colonMatch[2] || '{"sinkholed":true}',
      });
    } else if (/^\d{3}$/.test(rhs)) {
      rules.push({ domain, statusCode: Number(rhs), body: '{"sinkholed":true}' });
    } else {
      rules.push({ domain, statusCode: 200, body: rhs || '{"sinkholed":true}' });
    }
  }
  return rules;
}

function computeBehaviorVerdict(
  preflight: PreflightReport | null,
  packets: PacketEvent[],
  fsEvents: FsEvent[],
): { label: string; cls: string; detail: string } {
  const honeypotHits = fsEvents.filter((e) => e.op === "HONEYPOT").length;
  if (honeypotHits > 0) {
    return {
      label: `HONEYPOT HIT (${honeypotHits})`,
      cls: "badge-danger",
      detail: "Sandbox script accessed decoy credentials, trap keys, or honeypot files!",
    };
  }
  const syscallHits = fsEvents.filter((e) => e.op === "SYSCALL").length;
  const blockedPackets = packets.filter((p) => p.action === "BLOCKED").length;
  const highRisks = preflight?.riskFindings.filter((r) => r.severity === "HIGH").length ?? 0;

  if (syscallHits >= 2 || blockedPackets >= 5) {
    return {
      label: "SUSPICIOUS",
      cls: "badge-danger",
      detail: `Sensitive syscalls (${syscallHits}) or repeated blocked outbound attempts (${blockedPackets})`,
    };
  }
  if (syscallHits > 0 || blockedPackets > 0 || highRisks > 0) {
    return {
      label: "CAUTION",
      cls: "badge-warn",
      detail: `Blocked traffic (${blockedPackets}), sensitive openat (${syscallHits}), or high-risk code (${highRisks})`,
    };
  }
  if (packets.length > 0) {
    return {
      label: "ACTIVE NET",
      cls: "badge-info",
      detail: `${packets.length} monitored packets captured cleanly`,
    };
  }
  return {
    label: "CLEAN",
    cls: "badge-ok",
    detail: "No suspicious syscalls, blocked exfiltration, or honeypot hits detected",
  };
}

function phaseBadgeInfo(status: SessionStatus): { label: string; cls: string; spinning: boolean } {
  switch (status.phase) {
    case "booting_vm":
      return { label: "BOOTING VM", cls: "badge-warn", spinning: true };
    case "pushing_files":
      return { label: "PUSHING FILES", cls: "badge-info", spinning: true };
    case "starting":
      return { label: "STARTING", cls: "badge-info", spinning: true };
    case "installing_deps":
      return { label: "INSTALLING PACKAGES", cls: "badge-warn", spinning: true };
    case "locking_network":
      return { label: "LOCKING NETWORK", cls: "badge-info", spinning: true };
    case "paused":
      return { label: "PAUSED (FROZEN)", cls: "badge-warn", spinning: false };
    case "running":
      return { label: `RUNNING (${status.engine ?? "sandbox"})`, cls: "badge-ok", spinning: false };
    case "completed":
      return { label: `COMPLETED (exit ${status.exitCode ?? 0})`, cls: "badge-ok", spinning: false };
    case "failed":
      return { label: `FAILED (exit ${status.exitCode ?? 1})`, cls: "badge-danger", spinning: false };
    default:
      return { label: "IDLE • ZERO HOST STATE", cls: "", spinning: false };
  }
}

export default function App() {
  const [stagedPaths, setStagedPaths] = useState<string[]>([]);
  const [stagedUploads, setStagedUploads] = useState<StagedUploadFile[]>([]);
  const [preflight, setPreflight] = useState<PreflightReport | null>(null);
  const [entrypoint, setEntrypoint] = useState<string>("main.py");
  const [engineMode, setEngineMode] = useState<EngineMode>("ephemeral_vm");
  const [networkPolicy, setNetworkPolicy] = useState<NetworkPolicy>("packages_then_offline");
  const [wifiBridgeState, setWifiBridgeState] = useState<HostWifiBridgeStatus>({
    running: false,
    external: false,
    port: 8765,
    note: "Host Wi-Fi bridge stopped",
  });
  const [hwBridgeState, setHwBridgeState] = useState<HostHardwareBridgeStatus>({
    running: false,
    port: 8766,
    mpsAvailable: false,
    note: "Host Hardware bridge stopped",
  });
  const [ramLimitMb, setRamLimitMb] = useState<number>(512);
  const [enableGpu, setEnableGpu] = useState<boolean>(false);

  const [showArgsDrawer, setShowArgsDrawer] = useState<boolean>(false);
  const [allowedDomainsText, setAllowedDomainsText] = useState<string>("");
  const [sinkholeRulesText, setSinkholeRulesText] = useState<string>("");
  const [enableHoneypot, setEnableHoneypot] = useState<boolean>(false);
  const [pythonVersion, setPythonVersion] = useState<string>("system");
  const [systemPackagesText, setSystemPackagesText] = useState<string>("");
  const [cliArgs, setCliArgs] = useState<string>("");
  const [envVarsText, setEnvVarsText] = useState<string>("");
  const [maxRuntimeSec, setMaxRuntimeSec] = useState<number>(0);
  const [enableHttpsDecrypt, setEnableHttpsDecrypt] = useState<boolean>(false);
  const [snapshots, setSnapshots] = useState<SandboxSnapshotInfo[]>([]);
  const [pipPackages, setPipPackages] = useState<PipPackageInfo[]>([]);
  const [extraPipPackages, setExtraPipPackages] = useState<string[]>([]);
  const [pipInstallText, setPipInstallText] = useState<string>("");
  const [installingPip, setInstallingPip] = useState<boolean>(false);
  const [activePysexePath, setActivePysexePath] = useState<string | null>(null);
  const [activePysexeManifest, setActivePysexeManifest] = useState<PysexeManifest | null>(null);
  const [pysexeModalMode, setPysexeModalMode] = useState<"create" | "manage" | null>(null);
  const [pysexeAutoRunOnOpen, setPysexeAutoRunOnOpen] = useState<boolean>(false);
  const [pysexeRetainFullLogs, setPysexeRetainFullLogs] = useState<boolean>(false);
  const [pysexeIncludeVenv, setPysexeIncludeVenv] = useState<boolean>(false);
  const [pysexeIncludeVmImage, setPysexeIncludeVmImage] = useState<boolean>(false);
  const [savingPysexe, setSavingPysexe] = useState<boolean>(false);
  const [lastPysexeSave, setLastPysexeSave] = useState<PysexeSaveResult | null>(null);
  const [editorFocusTarget, setEditorFocusTarget] = useState<{
    path: string;
    line: number;
    seq: number;
  } | null>(null);
  const [presets, setPresets] = useState<SessionPreset[]>(() => loadSavedPresets());
  const [originalTexts, setOriginalTexts] = useState<Record<string, string>>({});
  const [consoleCmdMode, setConsoleCmdMode] = useState<"shell" | "stdin">("stdin");
  const [stdinInput, setStdinInput] = useState<string>("");
  const [showRiskDetails, setShowRiskDetails] = useState<boolean>(false);

  const [capabilities, setCapabilities] = useState<SystemCapabilities | null>(null);
  const [metricsHistory, setMetricsHistory] = useState<ComputeMetrics[]>([]);
  const [vmReadiness, setVmReadiness] = useState<VmReadiness | null>(null);
  const [bootstrappingVm, setBootstrappingVm] = useState(false);
  const [wiping, setWiping] = useState(false);

  const [loadingFiles, setLoadingFiles] = useState(false);
  const [externalHover, setExternalHover] = useState(false);

  const [status, setStatus] = useState<SessionStatus>({
    running: false,
    paused: false,
    phase: "idle",
    phaseDetail: "Idle — zero host state",
    exitCode: null,
    engine: null,
    networkPolicy: "packages_then_offline",
    networkCurrentlyActive: false,
    gpuActive: false,
    webUiPort: null,
    webUiPorts: [],
    vncWsPort: null,
  });

  const [activeTab, setActiveTab] = useState<TabId>("console");
  const [themeId, setThemeId] = useState<ThemeId>(() => loadSavedThemeId());
  const activeTheme = getThemeById(themeId);
  const [files, setFiles] = useState<SandboxFileEntry[]>([]);
  const [selectedFile, setSelectedFile] = useState<string | null>(null);
  const [openTabs, setOpenTabs] = useState<OpenEditorTab[]>([]);
  const [activeEditorPath, setActiveEditorPath] = useState<string | null>(null);
  const [sandboxOverrides, setSandboxOverrides] = useState<Record<string, number[]>>({});
  const [consoleLines, setConsoleLines] = useState<ConsoleLine[]>([]);
  const [terminals, setTerminals] = useState<SandboxTerminalTab[]>([]);
  const [activeTermTab, setActiveTermTab] = useState<string>("main");
  const [openingTerminal, setOpeningTerminal] = useState<boolean>(false);
  const [guiWindows, setGuiWindows] = useState<GuiWindowInfo[]>([]);
  const [capturedWindows, setCapturedWindows] = useState<Record<string, number>>({});
  const [packets, setPackets] = useState<PacketEvent[]>([]);
  const [httpEvents, setHttpEvents] = useState<HttpTrafficEvent[]>([]);
  const [memorySnapshot, setMemorySnapshot] = useState<MemorySnapshot | null>(null);
  const [fsEvents, setFsEvents] = useState<FsEvent[]>([]);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);

  const listRefreshTimerRef = useRef<number | null>(null);
  const runningRef = useRef(status.running);
  runningRef.current = status.running;
  const stagedPathsRef = useRef(stagedPaths);
  stagedPathsRef.current = stagedPaths;
  const stagedUploadsRef = useRef(stagedUploads);
  stagedUploadsRef.current = stagedUploads;
  const sandboxOverridesRef = useRef(sandboxOverrides);
  sandboxOverridesRef.current = sandboxOverrides;
  const openTabsRef = useRef(openTabs);
  openTabsRef.current = openTabs;
  const capsRef = useRef(capabilities);
  capsRef.current = capabilities;
  const preflightRef = useRef(preflight);
  preflightRef.current = preflight;

  const scheduleFileTreeRefresh = () => {
    if (listRefreshTimerRef.current !== null) return;
    listRefreshTimerRef.current = window.setTimeout(() => {
      listRefreshTimerRef.current = null;
      void listSandboxFiles()
        .then((latest) => {
          if (latest.length > 0) setFiles(latest);
        })
        .catch(() => {});
    }, 350);
  };

  useEffect(() => {
    applyThemeToDocument(activeTheme);
    try {
      localStorage.setItem(THEME_STORAGE_KEY, activeTheme.id);
    } catch {
      // ignore storage errors
    }
  }, [activeTheme]);

  useEffect(() => {
    void getSystemCapabilities()
      .then((caps) => {
        setCapabilities(caps);
        if (caps.gpuSupported) setEnableGpu(true);
      })
      .catch(() => {});

    void checkVmReadiness()
      .then(setVmReadiness)
      .catch(() => {});

    void getHostWifiBridgeStatus()
      .then(setWifiBridgeState)
      .catch(() => {});

    void getHostHardwareBridgeStatus()
      .then(setHwBridgeState)
      .catch(() => {});

    let cleanupEvents: (() => void) | undefined;
    let cleanupDrag: (() => void) | undefined;

    void subscribeSandboxEvents({
      onConsole: (line) => setConsoleLines((prev) => [...prev.slice(-999), line]),
      onPacket: (pkt) => setPackets((prev) => [...prev.slice(-1999), pkt]),
      onHttp: (evt) => setHttpEvents((prev) => [...prev.slice(-499), evt]),
      onGuiWindows: (wins) => setGuiWindows(wins),
      onTermOutput: (evt) =>
        setTerminals((prev) =>
          prev.map((t) =>
            t.termId === evt.termId
              ? {
                  ...t,
                  output: (t.output + evt.text).slice(-40000),
                  closed: t.closed || evt.closed,
                }
              : t,
          ),
        ),
      onMemory: (mem) => {
        setMemorySnapshot(mem);
        const metricPoint: ComputeMetrics = {
          timestamp: mem.timestamp,
          engine: mem.engine,
          gpuAttached: Boolean(mem.gpu?.available),
          cpuPercent: mem.cpuPercent ?? 0,
          cpuCores: capsRef.current?.cpuCores ?? 1,
          ramUsedMb: mem.usedRamMb,
          ramTotalMb: mem.totalRamMb,
          processCount: mem.processes.length,
          gpu: mem.gpu,
        };
        setMetricsHistory((prev) => [...prev.slice(-59), metricPoint]);
      },
      onFsEvent: (evt) => {
        setFsEvents((prev) => [...prev.slice(-999), evt]);
        if (evt.op === "CREATE" || evt.op === "WRITE" || evt.op === "DELETE" || evt.op === "MKDIR") {
          scheduleFileTreeRefresh();
        }
      },
      onFilesUpdated: (latestFiles) => setFiles(latestFiles),
      onOpenPysexe: (capsulePath) => {
        void handleLoadPysexeCapsule(capsulePath);
      },
      onStatus: (next) => {
        setStatus((prev) => ({
          ...next,
          webUiPort: next.webUiPort ?? prev.webUiPort,
          webUiPorts: next.webUiPorts.length > 0 ? next.webUiPorts : prev.webUiPorts,
          vncWsPort: next.vncWsPort ?? prev.vncWsPort,
        }));
        if (next.webUiPort || next.webUiPorts.length > 0) {
          setActiveTab("preview");
        } else if (
          next.phase === "running" &&
          next.vncWsPort &&
          preflightRef.current?.detectedUiKind === "desktop"
        ) {
          setActiveTab("preview");
        } else if (next.phase === "failed") {
          setActiveTab("console");
        }
      },
    }).then((fn) => {
      cleanupEvents = fn;
    });

    void subscribeDragDrop({
      onHover: setExternalHover,
      onDropPaths: (paths) => {
        void handleDroppedOrSelectedPaths(paths);
      },
    }).then((fn) => {
      cleanupDrag = fn;
    });

    void takePendingPysexeOpens()
      .then((pending) => {
        if (pending.length > 0) {
          void handleLoadPysexeCapsule(pending[pending.length - 1]);
        }
      })
      .catch(() => {});

    return () => {
      cleanupEvents?.();
      cleanupDrag?.();
    };
  }, []);

  const refreshMetricsNow = async () => {
    try {
      const m = await getComputeMetrics();
      setMetricsHistory((prev) => [...prev.slice(-59), m]);
      const caps = await getSystemCapabilities();
      setCapabilities(caps);
    } catch {
      // Ignore transient poll errors when idle
    }
  };

  const handleDroppedOrSelectedPaths = async (paths: string[]) => {
    setErrorBanner(null);
    if (paths.length === 1 && paths[0].toLowerCase().endsWith(".pysexe")) {
      await handleLoadPysexeCapsule(paths[0]);
      return;
    }
    setLoadingFiles(true);
    try {
      if (runningRef.current) {
        const updated = await pushFilesToSandbox({ paths, uploadedFiles: [] });
        setFiles(updated);
        return;
      }
      const merged = Array.from(new Set([...stagedPathsRef.current, ...paths]));
      setStagedPaths(merged);
      const res = await inspectHostPaths(merged);
      setPreflight(res.report);
      setFiles(res.files);
      if (res.report.suggestedSystemPackages.length > 0) {
        setSystemPackagesText((prev) =>
          Array.from(new Set([...parseSystemPackagesText(prev), ...res.report.suggestedSystemPackages])).join(" "),
        );
      }
      if (res.report.entryCandidates.length > 0) {
        setEntrypoint(res.report.entryCandidates[0]);
      }
    } catch (err) {
      setErrorBanner(String(err));
    } finally {
      setLoadingFiles(false);
    }
  };

  const stageBrowserUploads = async (uploadedFiles: StagedUploadFile[]) => {
    setErrorBanner(null);
    setLoadingFiles(true);
    try {
      if (status.running) {
        const updated = await pushFilesToSandbox({ paths: [], uploadedFiles });
        setFiles(updated);
        return;
      }
      const nextUploads = [...stagedUploads, ...uploadedFiles];
      setStagedUploads(nextUploads);
      setOriginalTexts((prev) => {
        const next = { ...prev };
        const dec = new TextDecoder("utf-8", { fatal: false });
        for (const u of uploadedFiles) {
          if (!(u.relativePath in next)) {
            next[u.relativePath] = dec.decode(new Uint8Array(u.bytes));
          }
        }
        return next;
      });
      const res = await inspectUploadedFiles(nextUploads);
      setPreflight(res.report);
      setFiles(res.files);
      if (res.report.suggestedSystemPackages.length > 0) {
        setSystemPackagesText((prev) =>
          Array.from(new Set([...parseSystemPackagesText(prev), ...res.report.suggestedSystemPackages])).join(" "),
        );
      }
      if (res.report.entryCandidates.length > 0) {
        setEntrypoint(res.report.entryCandidates[0]);
      }
    } catch (err) {
      setErrorBanner(String(err));
    } finally {
      setLoadingFiles(false);
    }
  };

  const handlePick = async (directory: boolean) => {
    const picked = await pickFilesOrFolder(directory);
    if (picked && picked.length > 0) {
      await handleDroppedOrSelectedPaths(picked);
    }
  };

  const handleBootstrapVm = async () => {
    setErrorBanner(null);
    setBootstrappingVm(true);
    setActiveTab("console");
    try {
      const readiness = await bootstrapVmImage();
      setVmReadiness(readiness);
    } catch (err) {
      setErrorBanner(String(err));
    } finally {
      setBootstrappingVm(false);
    }
  };

  const buildMergedUploadsForStart = (overridesMap: Record<string, number[]>) => {
    const merged: StagedUploadFile[] = [...stagedUploadsRef.current];
    for (const [relativePath, bytes] of Object.entries(overridesMap)) {
      const idx = merged.findIndex((u) => u.relativePath === relativePath);
      if (idx >= 0) {
        merged[idx] = { relativePath, bytes };
      } else {
        merged.push({ relativePath, bytes });
      }
    }
    return merged;
  };

  const flushDirtyEditorTabs = async (): Promise<Record<string, number[]>> => {
    const nextOverrides = { ...sandboxOverridesRef.current };
    const dirtyTabs = openTabsRef.current.filter((t) => t.dirty && !t.preview.isBinary);
    if (dirtyTabs.length === 0) return nextOverrides;

    for (const tab of dirtyTabs) {
      const bytes = textToByteArray(tab.draftText);
      nextOverrides[tab.path] = bytes;
      if (status.engine !== null) {
        await writeSandboxFile(tab.path, tab.draftText);
      }
    }
    sandboxOverridesRef.current = nextOverrides;
    setSandboxOverrides(nextOverrides);
    setOpenTabs((prev) =>
      prev.map((t) =>
        t.dirty && !t.preview.isBinary
          ? {
              ...t,
              dirty: false,
              preview: {
                ...t.preview,
                textPreview: t.draftText,
                size: textToByteArray(t.draftText).length,
                contentB64: bytesToBase64(textToByteArray(t.draftText)),
              },
            }
          : t,
      ),
    );
    return nextOverrides;
  };

  const runExecution = async (overrideEntrypoint?: string) => {
    const targetEntry = overrideEntrypoint ?? entrypoint;
    setErrorBanner(null);
    let effectiveOverrides = sandboxOverridesRef.current;
    try {
      effectiveOverrides = await flushDirtyEditorTabs();
    } catch (err) {
      setErrorBanner(String(err));
      return;
    }
    setConsoleLines([]);
    setPackets([]);
    setHttpEvents([]);
    setGuiWindows([]);
    setCapturedWindows({});
    setFsEvents([]);
    setMetricsHistory([]);
    setActiveTab("console");
    setStatus((prev) => ({
      ...prev,
      running: true,
      paused: false,
      phase: "starting",
      phaseDetail: "Starting isolated sandbox...",
      exitCode: null,
      webUiPort: null,
      webUiPorts: [],
      vncWsPort: null,
    }));
    try {
      const next = await startSandbox({
        paths: stagedPaths,
        uploadedFiles: buildMergedUploadsForStart(effectiveOverrides),
        entrypoint: targetEntry,
        engineMode,
        networkPolicy,
        allowedDomains: parseSystemPackagesText(allowedDomainsText),
        ramLimitMb,
        enableGpu,
        pythonVersion,
        systemPackages: parseSystemPackagesText(systemPackagesText),
        cliArgs,
        envVars: parseEnvVarsText(envVarsText),
        maxRuntimeSec,
        enableHttpsDecrypt,
        enableHoneypot,
        sinkholeRules: parseSinkholeRulesText(sinkholeRulesText),
        extraPipPackages,
        pysexeCapsulePath: activePysexePath,
        useBundledVenv: Boolean(activePysexeManifest?.hasBundledVenv),
        useBundledVm: Boolean(
          activePysexeManifest?.hasBundledVm && (pysexeIncludeVmImage || !vmReadiness?.imageReady),
        ),
      });
      setStatus((prev) => ({
        ...prev,
        ...next,
        phase:
          TRANSITION_PHASES.has(prev.phase) ||
          prev.phase === "running" ||
          prev.phase === "paused" ||
          prev.phase === "completed" ||
          prev.phase === "failed"
            ? prev.phase
            : next.phase,
        phaseDetail: prev.phaseDetail || next.phaseDetail,
      }));
      const sandboxFiles = await listSandboxFiles();
      if (sandboxFiles.length > 0) setFiles(sandboxFiles);
    } catch (err) {
      setErrorBanner(String(err));
      setStatus((prev) => ({
        ...prev,
        running: false,
        paused: false,
        phase: "failed",
        phaseDetail: String(err),
        exitCode: 1,
      }));
    }
  };

  const handleStart = () => void runExecution();

  const handleRerun = async (overrideEntrypoint?: string) => {
    const targetEntry = overrideEntrypoint ?? entrypoint;
    setErrorBanner(null);
    setActiveTab("console");
    try {
      await flushDirtyEditorTabs();
      const next = await rerunSandbox({
        entrypoint: targetEntry,
        networkPolicy,
        allowedDomains: parseSystemPackagesText(allowedDomainsText),
        pythonVersion,
        systemPackages: parseSystemPackagesText(systemPackagesText),
        cliArgs,
        envVars: parseEnvVarsText(envVarsText),
        maxRuntimeSec,
        enableHttpsDecrypt,
        enableHoneypot,
        sinkholeRules: parseSinkholeRulesText(sinkholeRulesText),
        extraPipPackages,
        pysexeCapsulePath: activePysexePath,
        useBundledVenv: Boolean(activePysexeManifest?.hasBundledVenv),
        useBundledVm: Boolean(
          activePysexeManifest?.hasBundledVm && (pysexeIncludeVmImage || !vmReadiness?.imageReady),
        ),
      });
      setStatus((prev) => ({ ...prev, ...next }));
    } catch (err) {
      setErrorBanner(String(err));
    }
  };

  const handleRunTarget = async (targetEntry: string) => {
    if (targetEntry !== "__pytest__") {
      setEntrypoint(targetEntry);
    }
    if (hasActiveSession) {
      await handleRerun(targetEntry);
    } else {
      await runExecution(targetEntry);
    }
  };

  const handleTogglePause = async () => {
    setErrorBanner(null);
    try {
      if (status.paused) {
        await resumeSandbox();
      } else {
        await pauseSandbox();
      }
    } catch (err) {
      setErrorBanner(String(err));
    }
  };

  const handleSendConsoleCommand = async () => {
    const trimmed = stdinInput.trim();
    if (!trimmed && consoleCmdMode === "shell") return;
    setErrorBanner(null);
    try {
      const effectiveMode = status.running ? consoleCmdMode : "shell";
      if (effectiveMode === "shell") {
        await runSandboxShell(trimmed);
      } else {
        await sendSandboxStdin(stdinInput);
      }
      setStdinInput("");
    } catch (err) {
      setErrorBanner(String(err));
    }
  };

  const ensureSessionBooted = async () => {
    if (hasActiveSession || status.running) return;
    const next = await startSandbox({
      paths: [],
      uploadedFiles: [],
      entrypoint: "__idle_shell__",
      engineMode,
      networkPolicy,
      allowedDomains: parseSystemPackagesText(allowedDomainsText),
      ramLimitMb,
      enableGpu,
      pythonVersion,
      systemPackages: parseSystemPackagesText(systemPackagesText),
      cliArgs: "",
      envVars: parseEnvVarsText(envVarsText),
      maxRuntimeSec: 0,
      enableHttpsDecrypt,
      enableHoneypot,
      sinkholeRules: parseSinkholeRulesText(sinkholeRulesText),
      extraPipPackages,
    });
    setStatus((prev) => ({ ...prev, ...next }));
  };

  const handleOpenTerminal = async () => {
    setErrorBanner(null);
    setOpeningTerminal(true);
    try {
      await ensureSessionBooted();
      const term = await openSandboxTerminal();
      setTerminals((prev) => [...prev, { ...term, output: "", closed: false }]);
      setActiveTermTab(term.termId);
    } catch (err) {
      setErrorBanner(String(err));
    } finally {
      setOpeningTerminal(false);
    }
  };

  const handleCreateSandboxFile = async (path: string) => {
    setErrorBanner(null);
    const cleanPath = path.trim().replace(/^\/+/, "");
    if (!cleanPath) return;
    const starter = cleanPath.endsWith(".py")
      ? "# Created inside PySand RAM\nprint('Hello from PySand!')\n"
      : "";
    const bytes = textToByteArray(starter);
    setSandboxOverrides((prev) => ({ ...prev, [cleanPath]: bytes }));
    if (hasActiveSession) {
      const updated = await writeSandboxFile(cleanPath, starter);
      setFiles(updated);
    } else {
      setFiles((prev) => {
        if (prev.some((f) => f.path === cleanPath)) return prev;
        return [
          ...prev,
          {
            path: cleanPath,
            size: bytes.length,
            isDir: false,
            modifiedAt: "created",
            origin: "created",
          },
        ];
      });
    }
    if (cleanPath.endsWith(".py")) {
      setEntrypoint(cleanPath);
    }
    await handleInspectFile(cleanPath);
  };

  const handleCreateSandboxFolder = async (path: string) => {
    setErrorBanner(null);
    const clean = path.trim().replace(/^\/+/, "");
    if (!clean) return;
    if (hasActiveSession) {
      const updated = await createSandboxFolder(clean);
      setFiles(updated);
      return;
    }
    // Pre-boot: create an empty .gitkeep placeholder marker inside staged folder cleanly or update directory preview
    const keepPath = `${clean}/.pysand_dir`;
    const nextUploads = [...stagedUploadsRef.current, { relativePath: keepPath, bytes: [] }];
    setStagedUploads(nextUploads);
    setFiles((prev) => {
      if (prev.some((f) => f.path === clean && f.isDir)) return prev;
      return [
        ...prev,
        {
          path: clean,
          size: 0,
          isDir: true,
          modifiedAt: "created",
          origin: "created",
        },
      ];
    });
  };

  const handleRenameSandboxPath = async (oldPath: string, newPath: string) => {
    setErrorBanner(null);
    const cleanOld = oldPath.trim().replace(/^\/+/, "").replace(/\/+$/, "");
    const cleanNew = newPath.trim().replace(/^\/+/, "").replace(/\/+$/, "");
    if (!cleanOld || !cleanNew || cleanOld === cleanNew) return;

    const remapPath = (p: string): string | null => {
      if (p === cleanOld) return cleanNew;
      if (p.startsWith(`${cleanOld}/`)) return `${cleanNew}${p.slice(cleanOld.length)}`;
      return null;
    };

    try {
      if (hasActiveSession) {
        const updated = await renameSandboxPath(cleanOld, cleanNew);
        setFiles(updated);
      } else {
        let baseUploads = stagedUploadsRef.current;
        if (stagedPathsRef.current.length > 0) {
          baseUploads = await materializeStagedFiles(stagedPathsRef.current, baseUploads);
          stagedPathsRef.current = [];
          setStagedPaths([]);
        }
        const remappedUploads = baseUploads.map((u) => {
          const r = remapPath(u.relativePath);
          return r ? { ...u, relativePath: r } : u;
        });
        stagedUploadsRef.current = remappedUploads;
        setStagedUploads(remappedUploads);
        const res = await inspectUploadedFiles(remappedUploads);
        setPreflight(res.report);
        setFiles(res.files);
      }

      const nextOverrides: Record<string, number[]> = {};
      for (const [k, v] of Object.entries(sandboxOverridesRef.current)) {
        nextOverrides[remapPath(k) ?? k] = v;
      }
      sandboxOverridesRef.current = nextOverrides;
      setSandboxOverrides(nextOverrides);

      setOpenTabs((prev) =>
        prev.map((t) => {
          const np = remapPath(t.path);
          return np ? { ...t, path: np, preview: { ...t.preview, path: np } } : t;
        }),
      );
      if (activeEditorPath && remapPath(activeEditorPath)) {
        setActiveEditorPath(remapPath(activeEditorPath));
      }
      if (selectedFile && remapPath(selectedFile)) {
        setSelectedFile(remapPath(selectedFile));
      }
      if (remapPath(entrypoint)) {
        setEntrypoint(remapPath(entrypoint)!);
      }
    } catch (err) {
      setErrorBanner(String(err));
    }
  };

  const handleDeleteSandboxPath = async (targetPath: string, _isDir: boolean) => {
    setErrorBanner(null);
    const clean = targetPath.trim().replace(/^\/+/, "").replace(/\/+$/, "");
    if (!clean) return;
    const isMatchOrChild = (p: string) => p === clean || p.startsWith(`${clean}/`);

    try {
      if (hasActiveSession) {
        const updated = await deleteSandboxPath(clean);
        setFiles(updated);
      } else {
        let baseUploads = stagedUploadsRef.current;
        if (stagedPathsRef.current.length > 0) {
          baseUploads = await materializeStagedFiles(stagedPathsRef.current, baseUploads);
          stagedPathsRef.current = [];
          setStagedPaths([]);
        }
        const filteredUploads = baseUploads.filter((u) => !isMatchOrChild(u.relativePath));
        stagedUploadsRef.current = filteredUploads;
        setStagedUploads(filteredUploads);
        if (filteredUploads.length > 0) {
          const res = await inspectUploadedFiles(filteredUploads);
          setPreflight(res.report);
          setFiles(res.files);
          if (isMatchOrChild(entrypoint) && res.report.entryCandidates.length > 0) {
            setEntrypoint(res.report.entryCandidates[0]);
          }
        } else {
          setPreflight(null);
          setFiles([]);
        }
      }

      const nextOverrides: Record<string, number[]> = {};
      for (const [k, v] of Object.entries(sandboxOverridesRef.current)) {
        if (!isMatchOrChild(k)) nextOverrides[k] = v;
      }
      sandboxOverridesRef.current = nextOverrides;
      setSandboxOverrides(nextOverrides);

      setOpenTabs((prev) => {
        const remaining = prev.filter((t) => !isMatchOrChild(t.path));
        if (activeEditorPath && isMatchOrChild(activeEditorPath)) {
          setActiveEditorPath(remaining[remaining.length - 1]?.path ?? null);
        }
        return remaining;
      });
      if (selectedFile && isMatchOrChild(selectedFile)) {
        setSelectedFile(null);
      }
    } catch (err) {
      setErrorBanner(String(err));
    }
  };

  const buildCurrentPysexeConfigAndState = (
    autoRunFlag: boolean,
    retainLogsFlag: boolean,
    includeVenvFlag: boolean,
    includeVmFlag: boolean,
  ): { config: PysexeConfig; sandboxState: PysexeStateSnapshot } => {
    const origins: Record<string, string> = {};
    for (const f of files) {
      if (!f.isDir) {
        origins[f.path] = f.path in sandboxOverridesRef.current ? "modified" : f.origin;
      }
    }
    const pinnedPip =
      pipPackages.length > 0
        ? pipPackages.map((p) => `${p.name}==${p.version}`)
        : extraPipPackages;
    return {
      config: {
        entrypoint,
        engineMode,
        networkPolicy,
        allowedDomains: parseSystemPackagesText(allowedDomainsText),
        ramLimitMb,
        enableGpu,
        pythonVersion,
        systemPackages: parseSystemPackagesText(systemPackagesText),
        cliArgs,
        envVars: parseEnvVarsText(envVarsText),
        maxRuntimeSec,
        enableHttpsDecrypt,
        enableHoneypot,
        sinkholeRules: parseSinkholeRulesText(sinkholeRulesText),
        installedPipPackages: pinnedPip,
        uiThemeId: themeId,
        autoRunOnOpen: autoRunFlag,
        retainFullLogs: retainLogsFlag,
        includeVenv: includeVenvFlag,
        includeVmImage: includeVmFlag,
      },
      sandboxState: {
        fileOrigins: origins,
        consoleLines: retainLogsFlag ? consoleLines.slice(-1000) : [],
        fsEvents: retainLogsFlag ? fsEvents.slice(-1000) : [],
        packets: retainLogsFlag ? packets.slice(-2000) : [],
        httpEvents: retainLogsFlag ? httpEvents.slice(-500) : [],
        metricsHistory: retainLogsFlag ? metricsHistory.slice(-120) : [],
        memorySnapshot: retainLogsFlag ? memorySnapshot : null,
      },
    };
  };

  const applyLoadedPysexeResponse = async (res: PysexeLoadResponse) => {
    if (status.engine !== null || status.running) {
      try {
        const wiped = await stopAndWipeSandbox();
        setStatus(wiped);
      } catch {
        // Proceed cleanly even if stopping idle session returned nothing
      }
    }

    const cfg = res.manifest.config;
    stagedPathsRef.current = [];
    setStagedPaths([]);
    stagedUploadsRef.current = res.uploadedFiles;
    setStagedUploads(res.uploadedFiles);
    sandboxOverridesRef.current = {};
    setSandboxOverrides({});
    setOpenTabs([]);
    setActiveEditorPath(null);
    setSelectedFile(null);
    setOriginalTexts({});
    setTerminals([]);
    setGuiWindows([]);
    setCapturedWindows({});

    setFiles(res.entries);
    setPreflight(res.preflight);
    setEntrypoint(cfg.entrypoint || res.preflight.entryCandidates[0] || "main.py");
    setEngineMode(cfg.engineMode);
    setNetworkPolicy(cfg.networkPolicy);
    setAllowedDomainsText(cfg.allowedDomains.join(", "));
    setRamLimitMb(cfg.ramLimitMb);
    setEnableGpu(cfg.enableGpu);
    setPythonVersion(cfg.pythonVersion || "system");
    setSystemPackagesText(cfg.systemPackages.join(" "));
    setCliArgs(cfg.cliArgs || "");
    setEnvVarsText(cfg.envVars.map(([k, v]) => `${k}=${v}`).join("\n"));
    setMaxRuntimeSec(cfg.maxRuntimeSec || 0);
    setEnableHttpsDecrypt(Boolean(cfg.enableHttpsDecrypt));
    setEnableHoneypot(Boolean(cfg.enableHoneypot));
    setSinkholeRulesText(
      cfg.sinkholeRules.map((r) => `${r.domain}=${r.statusCode}:${r.body}`).join("\n"),
    );
    setExtraPipPackages(cfg.installedPipPackages || []);
    setPipPackages(
      (cfg.installedPipPackages || []).map((spec) => {
        const [n, v] = spec.split("==");
        return { name: n, version: v ?? "latest" };
      }),
    );
    setPysexeAutoRunOnOpen(Boolean(cfg.autoRunOnOpen));
    setPysexeRetainFullLogs(Boolean(cfg.retainFullLogs));
    setPysexeIncludeVenv(Boolean(res.manifest.hasBundledVenv));
    setPysexeIncludeVmImage(Boolean(res.manifest.hasBundledVm));
    setActivePysexePath(res.capsulePath);
    setActivePysexeManifest(res.manifest);
    setLastPysexeSave(null);

    if (PYSAND_THEMES.some((t) => t.id === cfg.uiThemeId)) {
      setThemeId(cfg.uiThemeId as ThemeId);
    }

    const dec = new TextDecoder("utf-8", { fatal: false });
    const origMap: Record<string, string> = {};
    for (const u of res.uploadedFiles) {
      if (!u.bytes.slice(0, 512).includes(0)) {
        origMap[u.relativePath] = dec.decode(new Uint8Array(u.bytes));
      }
    }
    setOriginalTexts(origMap);

    const restoredPackets = res.manifest.state.packets || [];
    const restoredHttp = res.manifest.state.httpEvents || [];
    const restoredMetrics = res.manifest.state.metricsHistory || [];
    const restoredMemory = res.manifest.state.memorySnapshot ?? null;
    const restoredFs = res.manifest.state.fsEvents || [];
    const restoredConsole = res.manifest.state.consoleLines || [];

    setPackets(restoredPackets);
    setHttpEvents(restoredHttp);
    setMetricsHistory(restoredMetrics);
    setMemorySnapshot(restoredMemory);
    setFsEvents(restoredFs);
    setConsoleLines([
      ...restoredConsole,
      {
        timestamp: new Date().toTimeString().slice(0, 8),
        stream: "system",
        text: `Loaded .pysexe capsule "${res.manifest.name}" (${res.entries.filter((e) => !e.isDir).length} files, ${(res.compressedBytes / 1024).toFixed(1)} KB${res.manifest.hasBundledVenv ? ", +bundled .venv" : ""}${res.manifest.hasBundledVm ? ", +bundled Linux VM" : ""}${restoredPackets.length || restoredMetrics.length ? `, +${restoredPackets.length} pkts / ${restoredMetrics.length} metrics` : ""}).`,
      },
    ]);

    if (cfg.networkPolicy !== "host_network") {
      void setHostWifiBridge(false).then(setWifiBridgeState).catch(() => {});
      void setHostHardwareBridge(false).then(setHwBridgeState).catch(() => {});
    }

    if (cfg.autoRunOnOpen) {
      if (cfg.networkPolicy === "host_network") {
        setErrorBanner(
          'Capsule requests "Allow Host & LAN Network (Direct)" with Auto-Run enabled — blocked auto-execution for safety. Review files/risks and click Run Isolated manually.',
        );
      } else {
        setStatus((prev) => ({
          ...prev,
          running: true,
          paused: false,
          phase: "starting",
          phaseDetail: `Auto-launching .pysexe capsule (${cfg.entrypoint})...`,
          exitCode: null,
        }));
        const next = await startSandbox({
          paths: [],
          uploadedFiles: res.uploadedFiles,
          entrypoint: cfg.entrypoint,
          engineMode: cfg.engineMode,
          networkPolicy: cfg.networkPolicy,
          allowedDomains: cfg.allowedDomains,
          ramLimitMb: cfg.ramLimitMb,
          enableGpu: cfg.enableGpu,
          pythonVersion: cfg.pythonVersion || "system",
          systemPackages: cfg.systemPackages,
          cliArgs: cfg.cliArgs,
          envVars: cfg.envVars,
          maxRuntimeSec: cfg.maxRuntimeSec,
          enableHttpsDecrypt: Boolean(cfg.enableHttpsDecrypt),
          enableHoneypot: Boolean(cfg.enableHoneypot),
          sinkholeRules: cfg.sinkholeRules,
          extraPipPackages: cfg.installedPipPackages,
          pysexeCapsulePath: res.capsulePath,
          useBundledVenv: Boolean(res.manifest.hasBundledVenv),
          useBundledVm: Boolean(res.manifest.hasBundledVm),
        });
        setStatus((prev) => ({ ...prev, ...next }));
      }
    }
  };

  const handleLoadPysexeCapsule = async (capsulePath: string) => {
    setErrorBanner(null);
    setLoadingFiles(true);
    try {
      const res = await loadPysexeCapsule(capsulePath);
      await applyLoadedPysexeResponse(res);
    } catch (err) {
      setErrorBanner(String(err));
    } finally {
      setLoadingFiles(false);
    }
  };

  const handleOpenPysexePicker = async () => {
    const picked = await pickPysexeOpenPath();
    if (picked) {
      await handleLoadPysexeCapsule(picked);
    }
  };

  const handleCreatePysexeNew = async (params: {
    name: string;
    revisionNote: string;
    saveSnapshotLabel: string | null;
  }) => {
    const dest = await pickPysexeSavePath(params.name || "my-sandbox-app");
    if (!dest) return;
    setSavingPysexe(true);
    setErrorBanner(null);
    try {
      const effectiveOverrides = await flushDirtyEditorTabs();
      const { config, sandboxState } = buildCurrentPysexeConfigAndState(
        pysexeAutoRunOnOpen,
        pysexeRetainFullLogs,
        pysexeIncludeVenv,
        pysexeIncludeVmImage,
      );
      const res = await createPysexeCapsule({
        capsulePath: dest,
        name: params.name.trim() || "PySand Capsule",
        config,
        sandboxState,
        paths: stagedPathsRef.current,
        uploadedFiles: buildMergedUploadsForStart(effectiveOverrides),
        revisionNote: params.revisionNote,
        saveSnapshotLabel: params.saveSnapshotLabel,
      });
      setActivePysexePath(res.capsulePath);
      setActivePysexeManifest(res.manifest);
      setLastPysexeSave(res);
    } catch (err) {
      setErrorBanner(String(err));
    } finally {
      setSavingPysexe(false);
    }
  };

  const handleUpdateActivePysexe = async (params: {
    revisionNote: string;
    saveSnapshotLabel: string | null;
  }) => {
    if (!activePysexePath) return;
    setSavingPysexe(true);
    setErrorBanner(null);
    try {
      const effectiveOverrides = await flushDirtyEditorTabs();
      const { config, sandboxState } = buildCurrentPysexeConfigAndState(
        pysexeAutoRunOnOpen,
        pysexeRetainFullLogs,
        pysexeIncludeVenv,
        pysexeIncludeVmImage,
      );
      const res = await updatePysexeCapsule({
        capsulePath: activePysexePath,
        config,
        sandboxState,
        paths: stagedPathsRef.current,
        uploadedFiles: buildMergedUploadsForStart(effectiveOverrides),
        revisionNote: params.revisionNote,
        saveSnapshotLabel: params.saveSnapshotLabel,
      });
      setActivePysexeManifest(res.manifest);
      setLastPysexeSave(res);
    } catch (err) {
      setErrorBanner(String(err));
    } finally {
      setSavingPysexe(false);
    }
  };

  const handleRestorePysexeEmbeddedSnapshot = async (snapshotId: string) => {
    if (!activePysexePath) return;
    setSavingPysexe(true);
    setErrorBanner(null);
    try {
      const res = await restorePysexeSnapshot(activePysexePath, snapshotId);
      await applyLoadedPysexeResponse(res);
      setPysexeModalMode(null);
    } catch (err) {
      setErrorBanner(String(err));
    } finally {
      setSavingPysexe(false);
    }
  };

  const handleToggleHostWifiBridge = async () => {
    setErrorBanner(null);
    try {
      const next = await setHostWifiBridge(!wifiBridgeState.running);
      setWifiBridgeState(next);
    } catch (err) {
      setErrorBanner(String(err));
    }
  };

  const handleToggleHostHwBridge = async () => {
    setErrorBanner(null);
    try {
      const next = await setHostHardwareBridge(!hwBridgeState.running);
      setHwBridgeState(next);
    } catch (err) {
      setErrorBanner(String(err));
    }
  };

  const handleCreateSnapshot = async () => {
    setErrorBanner(null);
    try {
      const label = `Checkpoint ${snapshots.length + 1}`;
      const next = await createSandboxSnapshot(label);
      setSnapshots(next);
    } catch (err) {
      setErrorBanner(String(err));
    }
  };

  const handleRestoreSnapshot = async (snapshotId: string) => {
    setErrorBanner(null);
    try {
      const updated = await restoreSandboxSnapshot(snapshotId);
      setFiles(updated);
      const list = await listSandboxSnapshots();
      setSnapshots(list);
    } catch (err) {
      setErrorBanner(String(err));
    }
  };

  const handleRefreshPip = async () => {
    try {
      const pkgs = await listSandboxPipPackages();
      setPipPackages(pkgs);
    } catch {
      // ignore when session inactive
    }
  };

  const handleInstallPip = async () => {
    const pkgs = parseSystemPackagesText(pipInstallText);
    if (pkgs.length === 0) return;
    setErrorBanner(null);
    setInstallingPip(true);
    try {
      await installSandboxPipPackages(pkgs);
      setPipInstallText("");
      await handleRefreshPip();
    } catch (err) {
      setErrorBanner(String(err));
    } finally {
      setInstallingPip(false);
    }
  };

  const handleNetworkPolicyChange = async (nextPolicy: NetworkPolicy) => {
    setNetworkPolicy(nextPolicy);
    if (nextPolicy === "allowlist") {
      setShowArgsDrawer(true);
    }
    try {
      const bridgeState = await setHostWifiBridge(nextPolicy === "host_network");
      setWifiBridgeState(bridgeState);
      if (nextPolicy !== "host_network" && hwBridgeState.running) {
        const hwState = await setHostHardwareBridge(false);
        setHwBridgeState(hwState);
      }
    } catch (err) {
      setErrorBanner(String(err));
    }
    if (hasActiveSession || status.running) {
      setErrorBanner(null);
      try {
        const nextStatus = await setLiveNetworkPolicy(
          nextPolicy,
          parseSystemPackagesText(allowedDomainsText),
        );
        setStatus((prev) => ({ ...prev, ...nextStatus }));
      } catch (err) {
        setErrorBanner(String(err));
      }
    }
  };

  const handleSavePreset = () => {
    const name = window.prompt("Save current sandbox settings as preset:", "My Sandbox Profile");
    if (!name?.trim()) return;
    const preset: SessionPreset = {
      name: name.trim(),
      engineMode,
      networkPolicy,
      allowedDomainsText,
      ramLimitMb,
      enableGpu,
      pythonVersion,
      systemPackagesText,
      cliArgs,
      envVarsText,
      maxRuntimeSec,
      enableHttpsDecrypt,
      enableHoneypot,
      sinkholeRulesText,
    };
    const next = [...presets.filter((p) => p.name !== preset.name), preset];
    setPresets(next);
    localStorage.setItem(PRESETS_STORAGE_KEY, JSON.stringify(next));
  };

  const handleApplyPreset = (presetName: string) => {
    const p = presets.find((x) => x.name === presetName);
    if (!p) return;
    setEngineMode(p.engineMode);
    setNetworkPolicy(p.networkPolicy);
    setAllowedDomainsText(p.allowedDomainsText);
    setRamLimitMb(p.ramLimitMb);
    setEnableGpu(p.enableGpu);
    setPythonVersion(p.pythonVersion);
    setSystemPackagesText(p.systemPackagesText);
    setCliArgs(p.cliArgs);
    setEnvVarsText(p.envVarsText);
    setMaxRuntimeSec(p.maxRuntimeSec);
    setEnableHttpsDecrypt(p.enableHttpsDecrypt);
    setEnableHoneypot(Boolean(p.enableHoneypot));
    setSinkholeRulesText(p.sinkholeRulesText ?? "");
    void setHostWifiBridge(p.networkPolicy === "host_network")
      .then(setWifiBridgeState)
      .catch(() => {});
  };

  const handleExportAuditReport = async () => {
    const dest = await pickSavePath("pysand-audit-report.md");
    if (!dest) return;
    const domains = Array.from(
      new Set(packets.map((p) => p.url || p.domain).filter((x): x is string => Boolean(x))),
    );
    const md = [
      `# PySand Security & Execution Audit Report`,
      `- Generated: ${new Date().toISOString()}`,
      `- Entrypoint: \`${entrypoint}\` (${pythonVersion === "system" ? "system Python" : `Python ${pythonVersion}`})`,
      `- Engine: \`${status.engine ?? engineMode}\` | Network Policy: \`${status.networkPolicy}\``,
      ``,
      `## Pre-Flight Risk Findings (${preflight?.riskFindings.length ?? 0})`,
      ...(preflight?.riskFindings ?? []).map(
        (r) => `- **[${r.severity}]** \`${r.file}:${r.line}\` — ${r.category}: ${r.detail}`,
      ),
      ``,
      `## Sandbox Files (${files.length})`,
      ...files.map((f) => `- \`${f.path}\` (${f.isDir ? "dir" : `${f.size} B`}, ${f.origin})`),
      ``,
      `## Network Domains / HTTP URLs (${domains.length} DNS/SNI, ${httpEvents.length} HTTP/S)`,
      ...domains.map((d) => `- ${d}`),
      ...httpEvents.map((h) => `- [${h.timestamp}] ${h.method} ${h.url} -> ${h.statusCode ?? "?"}`),
      ``,
      `## Filesystem & Syscall Audit (${fsEvents.length})`,
      ...fsEvents.slice(-200).map((e) => `- [${e.timestamp}] **${e.op}** \`${e.path}\` (${e.detail})`),
      ``,
      `## Console Output (${consoleLines.length} lines)`,
      "```",
      ...consoleLines.slice(-300).map((l) => `[${l.timestamp}] [${l.stream}] ${l.text}`),
      "```",
    ].join("\n");
    try {
      await saveTextFile(dest, md);
    } catch (err) {
      setErrorBanner(String(err));
    }
  };

  const handleSaveScreenshot = async (pngBase64: string) => {
    const dest = await pickSavePath("pysand-ui-capture.png");
    if (!dest) return;
    try {
      await saveBase64File(dest, pngBase64);
    } catch (err) {
      setErrorBanner(String(err));
    }
  };

  const handleSendTerminalInput = async (termId: string, data: string) => {
    setErrorBanner(null);
    try {
      await sendSandboxTerminalInput(termId, data);
    } catch (err) {
      setErrorBanner(String(err));
    }
  };

  const handleCloseTerminal = async (termId: string) => {
    try {
      await closeSandboxTerminal(termId);
    } catch {
      // Ignore if session already terminated
    }
    setTerminals((prev) => prev.filter((t) => t.termId !== termId));
    if (activeTermTab === termId) {
      setActiveTermTab("main");
    }
  };

  const handleCaptureWindow = async (winId: string) => {
    setErrorBanner(null);
    try {
      const ep = await captureGuiWindow(winId);
      setCapturedWindows((prev) => ({ ...prev, [ep.winId]: ep.vncWsPort }));
    } catch (err) {
      setErrorBanner(String(err));
    }
  };

  const handleFocusWindow = async (winId: string) => {
    try {
      await focusGuiWindow(winId);
    } catch (err) {
      setErrorBanner(String(err));
    }
  };

  const handleStopAndWipe = async () => {
    setErrorBanner(null);
    setWiping(true);
    if (listRefreshTimerRef.current !== null) {
      clearTimeout(listRefreshTimerRef.current);
      listRefreshTimerRef.current = null;
    }
    try {
      const next = await stopAndWipeSandbox();
      setStatus(next);
      setWifiBridgeState({
        running: false,
        external: false,
        port: 8765,
        note: "Host Wi-Fi bridge stopped",
      });
      setHwBridgeState({
        running: false,
        port: 8766,
        mpsAvailable: false,
        note: "Host Hardware bridge stopped",
      });
      setSnapshots([]);
      setPipPackages([]);
      setExtraPipPackages([]);
      setActivePysexePath(null);
      setActivePysexeManifest(null);
      setLastPysexeSave(null);
      setPysexeRetainFullLogs(false);
      setPysexeIncludeVenv(false);
      setPysexeIncludeVmImage(false);
      setEditorFocusTarget(null);
      setFiles([]);
      setSelectedFile(null);
      setOpenTabs([]);
      setActiveEditorPath(null);
      setSandboxOverrides({});
      setMemorySnapshot(null);
      setMetricsHistory([]);
      setStagedPaths([]);
      setStagedUploads([]);
      setPreflight(null);
      setOriginalTexts({});
      setSystemPackagesText("");
      setHttpEvents([]);
      setTerminals([]);
      setActiveTermTab("main");
      setGuiWindows([]);
      setCapturedWindows({});
    } catch (err) {
      setErrorBanner(String(err));
    } finally {
      setWiping(false);
    }
  };

  const loadPreviewForPath = async (path: string): Promise<FileContentPreview> => {
    if (hasActiveSession) {
      try {
        return await previewSandboxFile(path);
      } catch {
        // Fallback to staged host/upload preview if file was added before boot
      }
    }
    return previewStagedFile({
      paths: stagedPathsRef.current,
      uploadedFiles: buildMergedUploadsForStart(sandboxOverridesRef.current),
      path,
    });
  };

  const handleInspectFile = async (path: string, line?: number) => {
    setSelectedFile(path);
    setActiveTab("files");
    if (line && line > 0) {
      setEditorFocusTarget({ path, line, seq: Date.now() });
    }
    const existing = openTabsRef.current.find((t) => t.path === path);
    if (existing) {
      setActiveEditorPath(path);
      return;
    }
    try {
      const preview = await loadPreviewForPath(path);
      if (preview.textPreview !== null && !(path in originalTexts)) {
        const entry = files.find((f) => f.path === path);
        if (!entry || entry.origin === "pushed") {
          setOriginalTexts((prev) => ({ ...prev, [path]: preview.textPreview as string }));
        }
      }
      setOpenTabs((prev) => [
        ...prev.filter((t) => t.path !== path),
        {
          path,
          preview,
          draftText: preview.textPreview ?? "",
          dirty: false,
        },
      ]);
      setActiveEditorPath(path);
    } catch (err) {
      setErrorBanner(String(err));
    }
  };

  const handleSaveFileEdit = async (path: string, content: string) => {
    setErrorBanner(null);
    const bytes = textToByteArray(content);
    const b64 = bytesToBase64(bytes);
    const nextOverrides = { ...sandboxOverridesRef.current, [path]: bytes };
    sandboxOverridesRef.current = nextOverrides;
    setSandboxOverrides(nextOverrides);

    if (hasActiveSession) {
      const updated = await writeSandboxFile(path, content);
      setFiles(updated);
      const refreshed = await previewSandboxFile(path);
      setOpenTabs((prev) =>
        prev.map((t) =>
          t.path === path ? { ...t, preview: refreshed, draftText: content, dirty: false } : t,
        ),
      );
    } else {
      setFiles((prev) =>
        prev.map((f) =>
          f.path === path ? { ...f, size: bytes.length, origin: "modified" } : f,
        ),
      );
      setOpenTabs((prev) =>
        prev.map((t) =>
          t.path === path
            ? {
                ...t,
                preview: {
                  ...t.preview,
                  size: bytes.length,
                  isBinary: false,
                  textPreview: content,
                  contentB64: b64,
                },
                draftText: content,
                dirty: false,
              }
            : t,
        ),
      );
    }
  };

  const handleSaveBinaryEdit = async (path: string, contentB64: string) => {
    setErrorBanner(null);
    const bytes = b64ToByteArray(contentB64);
    const nextOverrides = { ...sandboxOverridesRef.current, [path]: bytes };
    sandboxOverridesRef.current = nextOverrides;
    setSandboxOverrides(nextOverrides);

    if (hasActiveSession) {
      const updated = await writeSandboxFileB64(path, contentB64);
      setFiles(updated);
      const refreshed = await previewSandboxFile(path);
      setOpenTabs((prev) =>
        prev.map((t) => (t.path === path ? { ...t, preview: refreshed, dirty: false } : t)),
      );
    } else {
      setFiles((prev) =>
        prev.map((f) =>
          f.path === path ? { ...f, size: bytes.length, origin: "modified" } : f,
        ),
      );
      setOpenTabs((prev) =>
        prev.map((t) =>
          t.path === path
            ? {
                ...t,
                preview: {
                  ...t.preview,
                  size: bytes.length,
                  contentB64,
                },
                dirty: false,
              }
            : t,
        ),
      );
    }
  };

  const handleRevertFile = async (path: string) => {
    const orig = originalTexts[path];
    if (orig === undefined) return;
    setErrorBanner(null);
    const nextOverrides = { ...sandboxOverridesRef.current };
    delete nextOverrides[path];
    sandboxOverridesRef.current = nextOverrides;
    setSandboxOverrides(nextOverrides);

    if (hasActiveSession) {
      const updated = await writeSandboxFile(path, orig);
      setFiles(updated);
      const refreshed = await previewSandboxFile(path);
      setOpenTabs((prev) =>
        prev.map((t) =>
          t.path === path ? { ...t, preview: refreshed, draftText: orig, dirty: false } : t,
        ),
      );
    } else {
      const refreshed = await loadPreviewForPath(path);
      setOpenTabs((prev) =>
        prev.map((t) =>
          t.path === path ? { ...t, preview: refreshed, draftText: orig, dirty: false } : t,
        ),
      );
    }
  };

  const handlePullFile = async (sandboxPath: string) => {
    const baseName = sandboxPath.split("/").pop() || "sandbox-file";
    const dest = await pickSavePath(baseName);
    if (!dest) return;
    try {
      await pullSandboxFile(sandboxPath, dest);
    } catch (err) {
      setErrorBanner(String(err));
    }
  };

  const handleExportCreatedZip = async () => {
    const dest = await pickSavePath("pysand-outputs.zip");
    if (!dest) return;
    try {
      await exportCreatedZip(dest);
    } catch (err) {
      setErrorBanner(String(err));
    }
  };

  const handleExportPcap = async () => {
    const dest = await pickSavePath("pysand-capture.pcap");
    if (!dest) return;
    try {
      await exportPcap(dest);
    } catch (err) {
      setErrorBanner(String(err));
    }
  };

  const showVmBootstrapBanner =
    vmReadiness &&
    !vmReadiness.imageReady &&
    (engineMode === "ephemeral_vm" || preflight?.recommendedEngine === "ephemeral_vm");

  const badge = phaseBadgeInfo(status);
  const showPhaseStrip = status.phase !== "idle";
  const hasActiveSession = status.engine !== null;
  const highRisks = preflight?.riskFindings.filter((r) => r.severity === "HIGH").length ?? 0;
  const verdict = computeBehaviorVerdict(preflight, packets, fsEvents);
  const hasTestFiles = files.some((f) => !f.isDir && /(^|\/)(test_[^/]+|[^/]+_test)\.py$/i.test(f.path));

  return (
    <div className="pysand-shell">
      <header className="topbar">
        <div className="brand">
          <Shield size={18} color="var(--accent-fg)" />
          <span>PySand</span>
          {capabilities && (
            <span
              className={`badge ${capabilities.gpuSupported ? "badge-ok" : "badge-info"}`}
              title={[
                capabilities.gpuReason,
                `VM: ${capabilities.vmImageReady ? "Ready" : "Pending"}`,
                `Docker: ${capabilities.dockerRunning ? "Running" : capabilities.dockerInstalled ? "Stopped" : "Not Installed"}`,
                wifiBridgeState.note,
                hwBridgeState.note,
              ].join(" • ")}
            >
              {capabilities.computeLabel}
            </span>
          )}
          <span className={`badge ${badge.cls}`} title={status.phaseDetail}>
            {badge.spinning && (
              <Loader2 size={11} style={{ animation: "spin 1s linear infinite" }} />
            )}
            {badge.label}
          </span>
          <span className={`badge ${verdict.cls}`} title={verdict.detail}>
            <ShieldAlert size={11} /> {verdict.label}
          </span>
          {preflight && status.phase === "idle" && (
            <span className="badge badge-info">UI: {preflight.detectedUiKind}</span>
          )}
          {preflight && preflight.riskFindings.length > 0 && (
            <span
              className={`badge ${highRisks > 0 ? "badge-danger" : "badge-warn"}`}
              style={{ cursor: "pointer" }}
              onClick={() => setShowRiskDetails((v) => !v)}
              title="Click to inspect pre-flight static risk findings"
            >
              <AlertTriangle size={11} /> {preflight.riskFindings.length} risks
            </span>
          )}
        </div>

        <div className="controls">
          <label style={{ fontSize: 11, color: "var(--text-muted)" }}>Entry:</label>
          {preflight && preflight.entryCandidates.length > 1 ? (
            <select
              value={entrypoint}
              onChange={(e) => setEntrypoint(e.target.value)}
              disabled={status.running}
            >
              {preflight.entryCandidates.map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </select>
          ) : (
            <input
              type="text"
              value={entrypoint}
              onChange={(e) => setEntrypoint(e.target.value)}
              style={{ width: 130 }}
              title="Entrypoint script"
            />
          )}

          <select
            value={engineMode}
            onChange={(e) => setEngineMode(e.target.value as EngineMode)}
            disabled={status.running}
            title="Sandbox isolation engine"
          >
            <option value="ephemeral_vm">Disposable Linux VM (Default)</option>
            <option value="docker">Docker Container (CPU / GPU)</option>
          </select>

          <label
            style={{ display: "inline-flex", alignItems: "center", gap: 4, fontSize: 11, color: "var(--text-primary)" }}
            title={capabilities?.gpuReason ?? "GPU passthrough via Docker"}
          >
            <input
              type="checkbox"
              checked={enableGpu}
              disabled={status.running || !capabilities?.gpuSupported}
              onChange={(e) => setEnableGpu(e.target.checked)}
            />
            GPU
          </label>

          <select
            value={networkPolicy}
            onChange={(e) => void handleNetworkPolicyChange(e.target.value as NetworkPolicy)}
            title="Network isolation policy (switchable live mid-session)"
          >
            <option value="offline">Strict Offline (No Internet)</option>
            <option value="packages_then_offline">Install Packages Only → Offline</option>
            <option value="allowlist">Domain Allowlist Only</option>
            <option value="online">Allow Internet Only (Block Host/LAN)</option>
            <option value="host_network">Allow Host &amp; LAN Network (Direct)</option>
          </select>

          {networkPolicy === "host_network" && (
            <>
              <button
                type="button"
                onClick={() => void handleToggleHostWifiBridge()}
                title={
                  wifiBridgeState.note ||
                  "Toggle PySand's built-in read-only Host Wi-Fi Bridge on 127.0.0.1:8765"
                }
                style={{
                  borderColor: wifiBridgeState.running ? "var(--ok-fg)" : "var(--border-strong)",
                  background: wifiBridgeState.running ? "var(--ok-bg)" : "var(--btn-bg)",
                  color: wifiBridgeState.running ? "var(--ok-fg)" : "var(--text-muted)",
                  fontSize: 11,
                  padding: "4px 8px",
                }}
              >
                <Wifi size={12} /> {wifiBridgeState.running ? "Host Wi-Fi (:8765) ON" : "Host Wi-Fi OFF"}
              </button>
              <button
                type="button"
                onClick={() => void handleToggleHostHwBridge()}
                title={
                  hwBridgeState.note ||
                  "Opt-in Host Audio/Camera/Metal diagnostics bridge on 127.0.0.1:8766"
                }
                style={{
                  borderColor: hwBridgeState.running ? "var(--ok-fg)" : "var(--border-strong)",
                  background: hwBridgeState.running ? "var(--ok-bg)" : "var(--btn-bg)",
                  color: hwBridgeState.running ? "var(--ok-fg)" : "var(--text-muted)",
                  fontSize: 11,
                  padding: "4px 8px",
                }}
              >
                <Cpu size={12} /> {hwBridgeState.running ? "Host HW (:8766) ON" : "Host HW OFF"}
              </button>
            </>
          )}

          <input
            type="number"
            min={64}
            max={8192}
            step={64}
            value={ramLimitMb}
            onChange={(e) => setRamLimitMb(Number(e.target.value))}
            disabled={status.running}
            style={{ width: 72 }}
            title="RAM Limit (MB)"
          />
          <span style={{ fontSize: 11, color: "var(--text-muted)" }}>MB</span>

          <button
            type="button"
            className={showArgsDrawer ? "primary" : ""}
            onClick={() => {
              const next = !showArgsDrawer;
              setShowArgsDrawer(next);
              if (next && hasActiveSession) {
                void listSandboxSnapshots().then(setSnapshots).catch(() => {});
                void handleRefreshPip();
              }
            }}
            title="Configure Python version, Honeypot, DNS Sinkhole, Checkpoints, Live Pip, and HTTPS MITM"
          >
            <SlidersHorizontal size={13} /> Dev / Limits
          </button>

          {hasTestFiles && (
            <button
              type="button"
              disabled={status.running}
              onClick={() => void handleRunTarget("__pytest__")}
              title="Run pytest across your staged Python project inside the sandbox"
            >
              <FlaskConical size={13} /> Pytest
            </button>
          )}

          {!status.running ? (
            <>
              {hasActiveSession ? (
                <>
                  <button
                    type="button"
                    className="primary"
                    onClick={() => void handleRerun()}
                    title="Re-Run inside active sandbox with your saved file edits & cached virtualenv"
                  >
                    <RotateCcw size={13} /> Re-Run Isolated
                  </button>
                  <button
                    type="button"
                    onClick={handleStart}
                    disabled={loadingFiles}
                    title="Boot a clean fresh sandbox (keeps your saved PySand file edits)"
                  >
                    <Play size={13} /> Fresh Boot
                  </button>
                </>
              ) : (
                <button
                  type="button"
                  className="primary"
                  onClick={handleStart}
                  disabled={
                    loadingFiles ||
                    (stagedPaths.length === 0 &&
                      stagedUploads.length === 0 &&
                      Object.keys(sandboxOverrides).length === 0)
                  }
                >
                  <Play size={13} /> Run Isolated
                </button>
              )}
            </>
          ) : (
            <>
              <button
                type="button"
                onClick={handleTogglePause}
                title={status.paused ? "Resume execution (SIGCONT)" : "Freeze process mid-execution (SIGSTOP)"}
              >
                {status.paused ? <Play size={13} /> : <Pause size={13} />}
                {status.paused ? "Resume" : "Pause"}
              </button>
              <button type="button" className="danger" onClick={handleStopAndWipe} disabled={wiping}>
                <Square size={13} /> {wiping ? "Wiping..." : "Stop & Wipe"}
              </button>
            </>
          )}

          <button
            type="button"
            onClick={() => void handleOpenPysexePicker()}
            disabled={loadingFiles}
            title="Open a portable .pysexe capsule file (or double-click any .pysexe on your OS)"
          >
            <FolderOpen size={13} /> Open .pysexe
          </button>

          {activePysexePath ? (
            <button
              type="button"
              onClick={() => {
                setLastPysexeSave(null);
                setPysexeModalMode("manage");
              }}
              title={`Active .pysexe capsule: ${activePysexePath} — Click to save updates, snapshots, or view revisions`}
              style={{
                borderColor: "var(--accent-border)",
                background: "var(--accent-bg)",
                color: "var(--accent-fg)",
              }}
            >
              <Save size={13} /> {activePysexeManifest?.name || "Capsule"}.pysexe
              {activePysexeManifest?.snapshots.length ? ` (${activePysexeManifest.snapshots.length} snaps)` : ""}
            </button>
          ) : (
            <button
              type="button"
              onClick={() => {
                setLastPysexeSave(null);
                setPysexeRetainFullLogs(false);
                setPysexeIncludeVenv(false);
                setPysexeIncludeVmImage(false);
                setPysexeModalMode("create");
              }}
              disabled={
                stagedPaths.length === 0 &&
                stagedUploads.length === 0 &&
                Object.keys(sandboxOverrides).length === 0 &&
                files.length === 0
              }
              title="Package all project files, packages, and sandbox configuration into a compact .pysexe capsule"
            >
              <Box size={13} /> Create .pysexe
            </button>
          )}

          <button
            type="button"
            onClick={() => void handleExportAuditReport()}
            disabled={consoleLines.length === 0 && files.length === 0 && packets.length === 0}
            title="Export 1-click Markdown forensic audit report (risks, DNS/HTTP, syscalls, files, console)"
          >
            <FileDown size={13} /> Audit Report
          </button>

          <button
            type="button"
            onClick={handleStopAndWipe}
            disabled={wiping}
            title="Erase everything: sandbox RAM, VM overlays, and all Docker containers/volumes/stacks/images"
          >
            <Trash2 size={13} /> {wiping ? "Wiping..." : "Wipe All"}
          </button>

          <label
            style={{ display: "inline-flex", alignItems: "center", gap: 4, fontSize: 11, color: "var(--text-muted)" }}
            title="Switch PySand color theme"
          >
            <Palette size={13} color={activeTheme.swatch} />
            <select
              value={themeId}
              onChange={(e) => setThemeId(e.target.value as ThemeId)}
              style={{ fontSize: 11, padding: "4px 8px" }}
              title="Color Theme"
            >
              {PYSAND_THEMES.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </select>
          </label>
        </div>
      </header>

      {showArgsDrawer && (
        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: 12,
            padding: "8px 16px",
            background: "var(--bg-sidebar)",
            borderBottom: "1px solid var(--border)",
            flexWrap: "wrap",
            fontSize: 12,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <label style={{ color: "var(--text-muted)" }}>Python:</label>
            <select
              value={pythonVersion}
              onChange={(e) => setPythonVersion(e.target.value)}
              style={{ fontSize: 11, padding: "4px 8px" }}
              title="Python interpreter version (downloaded cleanly via uv inside sandbox when non-default)"
            >
              <option value="system">System Default (3.11)</option>
              <option value="3.10">Python 3.10</option>
              <option value="3.12">Python 3.12</option>
              <option value="3.13">Python 3.13</option>
            </select>
          </div>
          {networkPolicy === "allowlist" && (
            <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
              <label style={{ color: "var(--info-fg)" }}>Allow Domains:</label>
              <input
                type="text"
                placeholder="pypi.org, api.github.com"
                value={allowedDomainsText}
                onChange={(e) => setAllowedDomainsText(e.target.value)}
                style={{ width: 200 }}
                title="Only these domains will be reachable via nftables when Domain Allowlist policy is active"
              />
            </div>
          )}
          <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <label style={{ color: "var(--text-muted)" }}>OS Packages (apt):</label>
            <input
              type="text"
              placeholder="network-manager ffmpeg nmap"
              value={systemPackagesText}
              onChange={(e) => setSystemPackagesText(e.target.value)}
              style={{ width: 210 }}
              title="Dynamically installed per session via apt-get whenever a network option is selected"
            />
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <label style={{ color: "var(--text-muted)" }}>CLI Args:</label>
            <input
              type="text"
              placeholder="--port 8080 --verbose"
              value={cliArgs}
              onChange={(e) => setCliArgs(e.target.value)}
              style={{ width: 190 }}
            />
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <label style={{ color: "var(--text-muted)" }}>Env Vars (KEY=VAL):</label>
            <textarea
              rows={1}
              placeholder="API_KEY=demo&#10;DEBUG=1"
              value={envVarsText}
              onChange={(e) => setEnvVarsText(e.target.value)}
              style={{
                width: 220,
                height: 28,
                background: "var(--bg-input)",
                color: "var(--text-primary)",
                border: "1px solid var(--border-strong)",
                borderRadius: 6,
                padding: "4px 8px",
                fontSize: 11,
                fontFamily: "ui-monospace, monospace",
              }}
            />
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <label style={{ color: "var(--text-muted)" }}>Max Time (s):</label>
            <input
              type="number"
              min={0}
              max={86400}
              value={maxRuntimeSec}
              onChange={(e) => setMaxRuntimeSec(Math.max(0, Number(e.target.value)))}
              style={{ width: 76 }}
              title="Auto-timeout kill switch in seconds (0 = unlimited)"
            />
          </div>
          <label
            style={{ display: "inline-flex", alignItems: "center", gap: 6, color: "var(--text-primary)" }}
            title="Start a temporary per-session MITM CA & local HTTPS proxy inside the sandbox to inspect encrypted TLS URLs and payloads"
          >
            <input
              type="checkbox"
              checked={enableHttpsDecrypt}
              onChange={(e) => setEnableHttpsDecrypt(e.target.checked)}
            />
            HTTPS Decrypt (Ephemeral MITM)
          </label>
          <label
            style={{ display: "inline-flex", alignItems: "center", gap: 6, color: "var(--text-primary)" }}
            title="Plant decoy AWS/OpenAI/GitHub tokens & trap RSA/wallet files to flag exfiltration attempts immediately"
          >
            <input
              type="checkbox"
              checked={enableHoneypot}
              onChange={(e) => setEnableHoneypot(e.target.checked)}
            />
            Honeypot Decoys
          </label>
          <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <label style={{ color: "var(--text-muted)" }}>Sinkhole DNS:</label>
            <input
              type="text"
              placeholder='evil.com=200:{"ok":true}'
              value={sinkholeRulesText}
              onChange={(e) => setSinkholeRulesText(e.target.value)}
              style={{ width: 210 }}
              title="Redirect domains to mock local HTTP server inside sandbox (domain=code:body, separated by ; or newlines)"
            />
          </div>
          {hasActiveSession && (
            <>
              <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                <button
                  type="button"
                  onClick={() => void handleCreateSnapshot()}
                  style={{ padding: "4px 8px", fontSize: 11 }}
                  title="Capture a RAM workspace checkpoint in the active sandbox"
                >
                  <Camera size={12} /> Snapshot ({snapshots.length})
                </button>
                {snapshots.length > 0 && (
                  <select
                    value=""
                    onChange={(e) => {
                      if (e.target.value) void handleRestoreSnapshot(e.target.value);
                    }}
                    style={{ fontSize: 11, padding: "4px 8px" }}
                    title="Restore workspace files from a saved checkpoint"
                  >
                    <option value="">Restore checkpoint...</option>
                    {snapshots.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.label} ({s.timestamp}, {s.fileCount} files)
                      </option>
                    ))}
                  </select>
                )}
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                <Package size={12} color="var(--text-muted)" />
                <input
                  type="text"
                  placeholder="pip install requests..."
                  value={pipInstallText}
                  onChange={(e) => setPipInstallText(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      void handleInstallPip();
                    }
                  }}
                  style={{ width: 145, fontSize: 11 }}
                  title={`Installed packages (${pipPackages.length}): ${pipPackages.slice(0, 8).map((p) => `${p.name}==${p.version}`).join(", ")}`}
                />
                <button
                  type="button"
                  disabled={installingPip || !pipInstallText.trim()}
                  onClick={() => void handleInstallPip()}
                  style={{ padding: "4px 8px", fontSize: 11 }}
                >
                  {installingPip ? "Installing..." : `Pip Install (${pipPackages.length})`}
                </button>
              </div>
            </>
          )}
          <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <select
              value=""
              onChange={(e) => {
                if (e.target.value) handleApplyPreset(e.target.value);
              }}
              style={{ fontSize: 11, padding: "4px 8px" }}
              title="Load saved run preset"
            >
              <option value="">Presets ({presets.length})...</option>
              {presets.map((p) => (
                <option key={p.name} value={p.name}>
                  {p.name}
                </option>
              ))}
            </select>
            <button
              type="button"
              onClick={handleSavePreset}
              style={{ padding: "4px 8px", fontSize: 11 }}
              title="Save current settings as a reusable preset"
            >
              <BookmarkPlus size={12} /> Save Preset
            </button>
          </div>
        </div>
      )}

      {showPhaseStrip && (
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            padding: "6px 16px",
            fontSize: 12,
            borderBottom: "1px solid var(--border)",
            background:
              status.phase === "failed"
                ? "var(--danger-bg)"
                : status.phase === "completed"
                  ? "var(--ok-bg)"
                  : status.phase === "paused"
                    ? "var(--warn-bg)"
                    : "var(--bg-surface)",
            color:
              status.phase === "failed"
                ? "var(--danger-fg)"
                : status.phase === "completed"
                  ? "var(--ok-fg)"
                  : status.phase === "paused"
                    ? "var(--warn-fg)"
                    : "var(--text-primary)",
          }}
        >
          <span style={{ display: "flex", alignItems: "center", gap: 8 }}>
            {badge.spinning && (
              <Loader2 size={13} color="var(--accent-fg)" style={{ animation: "spin 1s linear infinite" }} />
            )}
            <b>Status:</b> {status.phaseDetail}
          </span>
          <span style={{ fontSize: 11, color: "var(--text-muted)" }}>
            Engine: {status.engine ?? "—"} • Network:{" "}
            {status.networkPolicy === "host_network"
              ? "Host & LAN Allowed (Direct)"
              : status.networkPolicy === "allowlist"
                ? "Domain Allowlist (Monitored)"
                : status.networkCurrentlyActive
                  ? "Internet Only (Monitored)"
                  : "Isolated / Offline"}
          </span>
        </div>
      )}

      {showVmBootstrapBanner && (
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            background: "var(--bg-surface)",
            color: "var(--text-primary)",
            padding: "8px 16px",
            fontSize: 12,
            borderBottom: "1px solid var(--border-strong)",
          }}
        >
          <span>
            <b>Disposable Linux VM (Zero Docker):</b> {vmReadiness.hypervisorDetail}. Base VM image not downloaded
            yet at <code>{vmReadiness.imagePath}</code>.
          </span>
          <button
            type="button"
            className="primary"
            disabled={bootstrappingVm || !vmReadiness.hypervisorAvailable}
            onClick={handleBootstrapVm}
          >
            <DownloadCloud size={13} />{" "}
            {bootstrappingVm ? "Downloading & Preparing VM..." : "Setup VM Image (No Docker)"}
          </button>
        </div>
      )}

      {errorBanner && (
        <div
          style={{
            background: "var(--danger-bg)",
            color: "var(--danger-fg)",
            padding: "8px 16px",
            fontSize: 12,
            borderBottom: "1px solid var(--danger-fg)",
          }}
        >
          {errorBanner}
        </div>
      )}

      <div className="workspace-grid">
        <aside className="sidebar">
          <DropZone
            running={status.running}
            loadingFiles={loadingFiles}
            externalHover={externalHover}
            onBrowserFilesDropped={stageBrowserUploads}
            onPickFiles={() => handlePick(false)}
            onPickFolder={() => handlePick(true)}
          />

          {preflight && (
            <div style={{ padding: "0 12px 10px", fontSize: 11, color: "var(--text-muted)" }}>
              <div>{preflight.reason}</div>
              {preflight.thirdPartyImports.length > 0 && (
                <div style={{ marginTop: 4 }}>
                  Detected libs: <code>{preflight.thirdPartyImports.join(", ")}</code>
                </div>
              )}
              {preflight.suggestedSystemPackages.length > 0 && (
                <div style={{ marginTop: 4, color: "var(--info-fg)" }}>
                  Auto OS tools (apt): <code>{preflight.suggestedSystemPackages.join(", ")}</code>
                </div>
              )}
              {preflight.riskFindings.length > 0 && (
                <div
                  style={{
                    marginTop: 8,
                    padding: "6px 8px",
                    borderRadius: 6,
                    background: highRisks > 0 ? "var(--danger-bg)" : "var(--warn-bg)",
                    border: `1px solid ${highRisks > 0 ? "var(--danger-fg)" : "var(--warn-fg)"}`,
                  }}
                >
                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      cursor: "pointer",
                      color: highRisks > 0 ? "var(--danger-fg)" : "var(--warn-fg)",
                      fontWeight: 600,
                    }}
                    onClick={() => setShowRiskDetails((v) => !v)}
                  >
                    <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                      <AlertTriangle size={12} /> Pre-Flight Risk Audit ({preflight.riskFindings.length})
                    </span>
                    <span>{showRiskDetails ? "Hide" : "Show"}</span>
                  </div>
                  {showRiskDetails && (
                    <div style={{ marginTop: 6, maxHeight: 140, overflowY: "auto" }}>
                      {preflight.riskFindings.map((rf, idx) => (
                        <div key={idx} style={{ marginBottom: 4, fontSize: 10, color: "var(--text-primary)" }}>
                          <span
                            className={`badge ${
                              rf.severity === "HIGH"
                                ? "badge-danger"
                                : rf.severity === "MEDIUM"
                                  ? "badge-warn"
                                  : "badge-info"
                            }`}
                            style={{ fontSize: 9, padding: "1px 5px", marginRight: 4 }}
                          >
                            {rf.severity}
                          </span>
                          <code>
                            {rf.file}:{rf.line}
                          </code>{" "}
                          — {rf.category}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          <FileExplorer
            files={files}
            loadingFiles={loadingFiles}
            selectedPath={selectedFile}
            dirtyPaths={new Set(openTabs.filter((t) => t.dirty).map((t) => t.path))}
            editedPaths={new Set(Object.keys(sandboxOverrides))}
            running={status.running}
            hasActiveSession={hasActiveSession}
            onRefresh={() => listSandboxFiles().then(setFiles)}
            onInspectFile={handleInspectFile}
            onCreateFile={handleCreateSandboxFile}
            onCreateFolder={handleCreateSandboxFolder}
            onRenamePath={handleRenameSandboxPath}
            onDeletePath={handleDeleteSandboxPath}
            onPullFile={handlePullFile}
            onExportCreatedZip={handleExportCreatedZip}
          />
        </aside>

        <main className="main-area">
          <div className="tabs">
            <button
              type="button"
              className={`tab-btn ${activeTab === "console" ? "active" : ""}`}
              onClick={() => setActiveTab("console")}
            >
              <Terminal size={13} /> Console ({consoleLines.length}
              {terminals.length > 0 ? ` • ${terminals.length} term` : ""})
            </button>
            <button
              type="button"
              className={`tab-btn ${activeTab === "files" ? "active" : ""}`}
              onClick={() => setActiveTab("files")}
            >
              <FileCode2 size={13} /> Files &amp; Editor
              {openTabs.length > 0 && (
                <span className={`badge ${openTabs.some((t) => t.dirty) ? "badge-warn" : "badge-info"}`}>
                  {openTabs.length}
                  {openTabs.some((t) => t.dirty) ? " *" : ""}
                </span>
              )}
            </button>
            <button
              type="button"
              className={`tab-btn ${activeTab === "preview" ? "active" : ""}`}
              onClick={() => setActiveTab("preview")}
            >
              <MonitorPlay size={13} /> App UI Preview{" "}
              {(status.webUiPorts.length > 0 || status.webUiPort || (status.vncWsPort && status.running)) && (
                <span className="badge badge-ok">
                  {guiWindows.length > 1
                    ? `${guiWindows.length} WINS`
                    : status.webUiPorts.length > 1
                      ? `${status.webUiPorts.length} WEB`
                      : "LIVE"}
                </span>
              )}
            </button>
            <button
              type="button"
              className={`tab-btn ${activeTab === "metrics" ? "active" : ""}`}
              onClick={() => {
                setActiveTab("metrics");
                void refreshMetricsNow();
              }}
            >
              <Gauge size={13} /> CPU &amp; GPU
            </button>
            <button
              type="button"
              className={`tab-btn ${activeTab === "network" ? "active" : ""}`}
              onClick={() => setActiveTab("network")}
            >
              <Network size={13} /> Packets ({packets.length})
            </button>
            <button
              type="button"
              className={`tab-btn ${activeTab === "memory" ? "active" : ""}`}
              onClick={() => setActiveTab("memory")}
            >
              <Cpu size={13} /> RAM &amp; Memory
            </button>
            <button
              type="button"
              className={`tab-btn ${activeTab === "events" ? "active" : ""}`}
              onClick={() => setActiveTab("events")}
            >
              <Activity size={13} /> FS &amp; Activity ({fsEvents.length})
            </button>
          </div>

          {activeTab === "console" && (
            <ConsoleWorkspace
              consoleLines={consoleLines}
              running={status.running}
              hasActiveSession={hasActiveSession}
              consoleCmdMode={consoleCmdMode}
              setConsoleCmdMode={setConsoleCmdMode}
              stdinInput={stdinInput}
              setStdinInput={setStdinInput}
              onSendConsoleCommand={() => void handleSendConsoleCommand()}
              terminals={terminals}
              activeTermTab={activeTermTab}
              setActiveTermTab={setActiveTermTab}
              openingTerminal={openingTerminal}
              onClearConsole={() => setConsoleLines([])}
              onOpenTerminal={() => void handleOpenTerminal()}
              onSendTerminalInput={(termId, data) => void handleSendTerminalInput(termId, data)}
              onResizeTerminal={(termId, rows, cols) => void resizeSandboxTerminal(termId, rows, cols)}
              onClearTerminal={(termId) =>
                setTerminals((prev) => prev.map((t) => (t.termId === termId ? { ...t, output: "" } : t)))
              }
              onCloseTerminal={(termId) => void handleCloseTerminal(termId)}
              onJumpToLocation={(p, ln) => void handleInspectFile(p, ln)}
              xtermTheme={activeTheme.xterm}
            />
          )}

          {activeTab === "files" && (
            <FileViewerTab
              openTabs={openTabs}
              activePath={activeEditorPath}
              files={files}
              stagedPaths={stagedPaths}
              uploadedFiles={buildMergedUploadsForStart(sandboxOverrides)}
              originalTexts={originalTexts}
              editedPaths={new Set(Object.keys(sandboxOverrides))}
              focusTarget={editorFocusTarget}
              hasTestFiles={hasTestFiles}
              running={status.running}
              onSelectTab={(p) => {
                setActiveEditorPath(p);
                setSelectedFile(p);
              }}
              onCloseTab={(p) => {
                setOpenTabs((prev) => {
                  const next = prev.filter((t) => t.path !== p);
                  if (activeEditorPath === p) {
                    setActiveEditorPath(next[next.length - 1]?.path ?? null);
                  }
                  return next;
                });
              }}
              onOpenFile={(p, ln) => void handleInspectFile(p, ln)}
              onChangeDraftText={(p, nextText) => {
                setOpenTabs((prev) =>
                  prev.map((t) =>
                    t.path === p ? { ...t, draftText: nextText, dirty: nextText !== (t.preview.textPreview ?? "") } : t,
                  ),
                );
              }}
              onSaveText={handleSaveFileEdit}
              onSaveBinary={handleSaveBinaryEdit}
              onRevertFile={handleRevertFile}
              onPullFile={handlePullFile}
              onRunFile={(p) => void handleRunTarget(p)}
              onRunPytest={() => void handleRunTarget("__pytest__")}
            />
          )}

          {activeTab === "preview" && (
            <PreviewPane
              webUiPorts={
                status.webUiPorts.length > 0
                  ? status.webUiPorts
                  : status.webUiPort
                    ? [status.webUiPort]
                    : []
              }
              vncWsPort={status.vncWsPort}
              guiWindows={guiWindows}
              capturedWindows={capturedWindows}
              running={status.running}
              phase={status.phase}
              phaseDetail={status.phaseDetail}
              onCaptureWindow={handleCaptureWindow}
              onCloseCapturedWindow={(wid) =>
                setCapturedWindows((prev) => {
                  const next = { ...prev };
                  delete next[wid];
                  return next;
                })
              }
              onFocusWindow={handleFocusWindow}
              onSaveScreenshot={handleSaveScreenshot}
            />
          )}

          {activeTab === "metrics" && (
            <MetricsPane
              capabilities={capabilities}
              history={metricsHistory}
              running={status.running}
              onRefresh={refreshMetricsNow}
            />
          )}

          {activeTab === "network" && (
            <NetworkInspector
              packets={packets}
              httpEvents={httpEvents}
              networkActive={status.networkCurrentlyActive}
              onExportPcap={handleExportPcap}
            />
          )}

          {activeTab === "memory" && (
            <MemoryInspector
              snapshot={memorySnapshot}
              onRefresh={() => dumpMemorySnapshot().then(setMemorySnapshot)}
              onInspectRegion={inspectProcessMemory}
              onScanMemory={scanProcessMemory}
            />
          )}

          {activeTab === "events" && (
            <div className="scroll-area">
              <div className="panel-header">
                <span style={{ display: "flex", alignItems: "center", gap: 6 }}>
                  <HardDrive size={12} /> Sandbox Filesystem, Process Spawn &amp; Syscall Audit Log
                </span>
              </div>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Operation</th>
                    <th>Virtual Path / Command</th>
                    <th>Detail</th>
                  </tr>
                </thead>
                <tbody>
                  {fsEvents.length === 0 ? (
                    <tr>
                      <td colSpan={4} style={{ padding: 16, color: "#64748b" }}>
                        No filesystem, spawn, or syscall events recorded yet.
                      </td>
                    </tr>
                  ) : (
                    fsEvents.map((e, i) => (
                      <tr key={i}>
                        <td>{e.timestamp}</td>
                        <td>
                          <span
                            className={`badge ${
                              e.op === "EXEC" || e.op === "SPAWN"
                                ? "badge-warn"
                                : e.op === "CONNECT" || e.op === "SYSCALL" || e.op === "HONEYPOT"
                                  ? "badge-danger"
                                  : "badge-info"
                            }`}
                          >
                            {e.op}
                          </span>
                        </td>
                        <td>{e.path}</td>
                        <td style={{ color: "var(--text-muted)" }}>{e.detail}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          )}
        </main>
      </div>

      {pysexeModalMode && (
        <PysexeModal
          mode={pysexeModalMode}
          activePath={activePysexePath}
          activeManifest={activePysexeManifest}
          defaultName={
            entrypoint.includes("/")
              ? entrypoint.split("/")[0]
              : entrypoint.replace(/\.py$/i, "") || "pysand-app"
          }
          entrypoint={entrypoint}
          networkPolicy={networkPolicy}
          fileCount={files.filter((f) => !f.isDir && !f.path.includes("__pycache__")).length}
          pipPackagesCount={pipPackages.length || extraPipPackages.length}
          hasActiveSession={hasActiveSession}
          autoRunOnOpen={pysexeAutoRunOnOpen}
          setAutoRunOnOpen={setPysexeAutoRunOnOpen}
          retainFullLogs={pysexeRetainFullLogs}
          setRetainFullLogs={setPysexeRetainFullLogs}
          includeVenv={pysexeIncludeVenv}
          setIncludeVenv={setPysexeIncludeVenv}
          includeVmImage={pysexeIncludeVmImage}
          setIncludeVmImage={setPysexeIncludeVmImage}
          saving={savingPysexe}
          lastSaveResult={lastPysexeSave}
          onClose={() => setPysexeModalMode(null)}
          onCreateNew={handleCreatePysexeNew}
          onUpdateExisting={handleUpdateActivePysexe}
          onRestoreSnapshot={handleRestorePysexeEmbeddedSnapshot}
        />
      )}
    </div>
  );
}
