export type EngineMode = "ephemeral_vm" | "docker";

export type ResolvedEngine = "ephemeral_vm" | "docker";

export type NetworkPolicy =
  | "offline"
  | "packages_then_offline"
  | "allowlist"
  | "online"
  | "host_network";

export type DetectedUiKind = "none" | "web" | "desktop";

export interface RiskFinding {
  severity: "HIGH" | "MEDIUM" | "INFO" | string;
  file: string;
  line: number;
  category: string;
  detail: string;
}

export interface PreflightReport {
  recommendedEngine: ResolvedEngine;
  detectedUiKind: DetectedUiKind;
  entryCandidates: string[];
  hasRequirements: boolean;
  thirdPartyImports: string[];
  suggestedSystemPackages: string[];
  riskFindings: RiskFinding[];
  reason: string;
}

export interface PreflightWithFiles {
  report: PreflightReport;
  files: SandboxFileEntry[];
}

export interface VmReadiness {
  hypervisorAvailable: boolean;
  hypervisorDetail: string;
  imageReady: boolean;
  imagePath: string;
}

export interface SystemCapabilities {
  computeLabel: string;
  gpuSupported: boolean;
  gpuReason: string;
  hostOs: string;
  hostArch: string;
  cpuCores: number;
  hostGpuName: string | null;
  dockerInstalled: boolean;
  dockerRunning: boolean;
  dockerGpuRuntime: boolean;
  qemuAvailable: boolean;
  vmImageReady: boolean;
}

export interface GpuMetrics {
  available: boolean;
  name: string;
  utilizationPercent: number;
  vramUsedMb: number;
  vramTotalMb: number;
  temperatureC: number | null;
}

export interface ComputeMetrics {
  timestamp: string;
  engine: ResolvedEngine | null;
  gpuAttached: boolean;
  cpuPercent: number;
  cpuCores: number;
  ramUsedMb: number;
  ramTotalMb: number;
  processCount: number;
  gpu: GpuMetrics | null;
}

export interface SandboxFileEntry {
  path: string;
  size: number;
  isDir: boolean;
  modifiedAt: string;
  origin: "pushed" | "generated" | "created" | "modified";
}

export interface FileContentPreview {
  path: string;
  size: number;
  isBinary: boolean;
  textPreview: string | null;
  hexPreview: string;
  contentB64?: string | null;
}

export interface PacketEvent {
  id: number;
  timestamp: string;
  direction: "IN" | "OUT";
  protocol: "TCP" | "UDP" | "DNS" | "HTTP" | "TLS" | "ICMP" | "OTHER";
  src: string;
  dst: string;
  bytes: number;
  action: "ALLOWED" | "BLOCKED";
  domain?: string | null;
  url?: string | null;
  asciiPreview: string;
  hexPreview: string;
}

export interface HttpTrafficEvent {
  timestamp: string;
  scheme: string;
  method: string;
  url: string;
  statusCode: number | null;
  detail: string;
}

export interface HostWifiBridgeStatus {
  running: boolean;
  external: boolean;
  port: number;
  note: string;
}

export interface HostHardwareBridgeStatus {
  running: boolean;
  port: number;
  mpsAvailable: boolean;
  note: string;
}

export interface SinkholeRule {
  domain: string;
  statusCode: number;
  body: string;
}

export interface SandboxSnapshotInfo {
  id: string;
  label: string;
  timestamp: string;
  fileCount: number;
}

export interface PipPackageInfo {
  name: string;
  version: string;
}

export interface SqliteTableInfo {
  name: string;
  sql: string;
  rowCount: number;
}

export interface SqliteQueryResult {
  columns: string[];
  rows: string[][];
  rowCount: number;
  note: string;
}

export interface SqliteInspectResponse {
  tables: SqliteTableInfo[];
  result: SqliteQueryResult | null;
}

export interface ArchiveEntryInfo {
  path: string;
  size: number;
  compressedSize: number;
  isDir: boolean;
}

export interface ProjectSearchMatch {
  path: string;
  line: number;
  column: number;
  text: string;
}

export interface ProcessInfo {
  pid: number;
  ppid: number;
  name: string;
  cmdline: string;
  rssKb: number;
  cpuPercent: number;
}

export interface MemoryRegion {
  addressRange: string;
  permissions: string;
  sizeKb: number;
  pathname: string;
}

export interface MemorySnapshot {
  timestamp: string;
  engine: ResolvedEngine;
  totalRamMb: number;
  usedRamMb: number;
  sandboxRssKb: number;
  cpuPercent: number | null;
  gpu: GpuMetrics | null;
  processes: ProcessInfo[];
  regions: MemoryRegion[];
}

export interface MemoryInspectResult {
  pid: number;
  addressRange: string;
  bytesRead: number;
  hexDump: string;
  strings: string[];
}

export interface MemoryScanMatch {
  addressRange: string;
  pathname: string;
  preview: string;
}

export interface SessionPreset {
  name: string;
  engineMode: EngineMode;
  networkPolicy: NetworkPolicy;
  allowedDomainsText: string;
  ramLimitMb: number;
  enableGpu: boolean;
  pythonVersion: string;
  systemPackagesText: string;
  cliArgs: string;
  envVarsText: string;
  maxRuntimeSec: number;
  enableHttpsDecrypt: boolean;
  enableHoneypot?: boolean;
  sinkholeRulesText?: string;
}

export interface FsEvent {
  timestamp: string;
  op:
    | "OPEN"
    | "READ"
    | "WRITE"
    | "CREATE"
    | "DELETE"
    | "MKDIR"
    | "SPAWN"
    | "EXEC"
    | "CONNECT"
    | "SYSCALL"
    | "HONEYPOT";
  path: string;
  detail: string;
}

export interface ConsoleLine {
  timestamp: string;
  stream: "stdout" | "stderr" | "system";
  text: string;
}

export type SandboxPhase =
  | "idle"
  | "booting_vm"
  | "pushing_files"
  | "starting"
  | "installing_deps"
  | "locking_network"
  | "running"
  | "paused"
  | "completed"
  | "failed";

export interface GuiWindowInfo {
  winId: string;
  title: string;
  width: number;
  height: number;
}

export interface CapturedWindowEndpoint {
  winId: string;
  vncWsPort: number;
}

export interface TermInfo {
  termId: string;
  title: string;
}

export interface TermOutputEvent {
  termId: string;
  text: string;
  closed: boolean;
}

export interface SessionStatus {
  running: boolean;
  paused: boolean;
  phase: SandboxPhase;
  phaseDetail: string;
  exitCode: number | null;
  engine: ResolvedEngine | null;
  networkPolicy: NetworkPolicy;
  networkCurrentlyActive: boolean;
  gpuActive: boolean;
  webUiPort: number | null;
  webUiPorts: number[];
  vncWsPort: number | null;
}

export interface PysexeConfig {
  entrypoint: string;
  engineMode: EngineMode;
  networkPolicy: NetworkPolicy;
  allowedDomains: string[];
  ramLimitMb: number;
  enableGpu: boolean;
  pythonVersion: string;
  systemPackages: string[];
  cliArgs: string;
  envVars: [string, string][];
  maxRuntimeSec: number;
  enableHttpsDecrypt: boolean;
  enableHoneypot: boolean;
  sinkholeRules: SinkholeRule[];
  installedPipPackages: string[];
  uiThemeId: string;
  autoRunOnOpen: boolean;
  retainFullLogs: boolean;
  includeVenv: boolean;
  includeVmImage: boolean;
}

export interface PysexeStateSnapshot {
  fileOrigins: Record<string, string>;
  consoleLines: ConsoleLine[];
  fsEvents: FsEvent[];
  packets: PacketEvent[];
  httpEvents: HttpTrafficEvent[];
  metricsHistory: ComputeMetrics[];
  memorySnapshot: MemorySnapshot | null;
}

export interface PysexeRevision {
  id: string;
  timestamp: string;
  note: string;
  fileCount: number;
  pipCount: number;
  rawBytes: number;
}

export interface PysexeSnapshotEntry {
  id: string;
  label: string;
  timestamp: string;
  fileCount: number;
  compressedBytes: number;
}

export interface PysexeManifest {
  formatVersion: number;
  pysandAppVersion: string;
  name: string;
  createdAt: string;
  updatedAt: string;
  config: PysexeConfig;
  state: PysexeStateSnapshot;
  revisions: PysexeRevision[];
  snapshots: PysexeSnapshotEntry[];
  hasBundledVenv: boolean;
  bundledVenvBytes: number;
  hasBundledVm: boolean;
  bundledVmBytes: number;
}

export interface PysexeSaveResult {
  capsulePath: string;
  fileCount: number;
  skippedBloatCount: number;
  rawBytes: number;
  compressedBytes: number;
  manifest: PysexeManifest;
}

export interface PysexeLoadResponse {
  capsulePath: string;
  compressedBytes: number;
  rawBytes: number;
  manifest: PysexeManifest;
  preflight: PreflightReport;
  entries: SandboxFileEntry[];
  uploadedFiles: { relativePath: string; bytes: number[] }[];
}
