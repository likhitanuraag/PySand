import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { open, save } from "@tauri-apps/plugin-dialog";
import type {
  ArchiveEntryInfo,
  CapturedWindowEndpoint,
  ComputeMetrics,
  ConsoleLine,
  EngineMode,
  FileContentPreview,
  FsEvent,
  GuiWindowInfo,
  HostHardwareBridgeStatus,
  HostWifiBridgeStatus,
  HttpTrafficEvent,
  MemoryInspectResult,
  MemoryScanMatch,
  MemorySnapshot,
  NetworkPolicy,
  PacketEvent,
  PipPackageInfo,
  PreflightWithFiles,
  ProjectSearchMatch,
  PysexeConfig,
  PysexeLoadResponse,
  PysexeSaveResult,
  PysexeStateSnapshot,
  SandboxFileEntry,
  SandboxSnapshotInfo,
  SessionStatus,
  SinkholeRule,
  SqliteInspectResponse,
  SystemCapabilities,
  TermInfo,
  TermOutputEvent,
  VmReadiness,
} from "../types";

export const isTauri = (): boolean =>
  typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

export interface StagedUploadFile {
  relativePath: string;
  bytes: number[];
}

export async function pickFilesOrFolder(directory: boolean): Promise<string[] | null> {
  if (!isTauri()) return null;
  const selected = await open({
    multiple: !directory,
    directory,
    title: directory ? "Select Python Project Folder" : "Select Python / Requirements Files",
  });
  if (!selected) return null;
  return Array.isArray(selected) ? selected : [selected];
}

export async function pickSavePath(defaultName: string): Promise<string | null> {
  if (!isTauri()) return null;
  return save({
    defaultPath: defaultName,
    title: "Save Sandbox Export",
  });
}

export async function pickPysexeOpenPath(): Promise<string | null> {
  if (!isTauri()) return null;
  const selected = await open({
    multiple: false,
    directory: false,
    filters: [{ name: "PySand Executable Capsule", extensions: ["pysexe"] }],
    title: "Open .pysexe Sandbox Capsule",
  });
  return typeof selected === "string" ? selected : null;
}

export async function pickPysexeSavePath(defaultName: string): Promise<string | null> {
  if (!isTauri()) return null;
  return save({
    defaultPath: defaultName.endsWith(".pysexe") ? defaultName : `${defaultName}.pysexe`,
    filters: [{ name: "PySand Executable Capsule", extensions: ["pysexe"] }],
    title: "Save .pysexe Sandbox Capsule",
  });
}

export async function inspectHostPaths(paths: string[]): Promise<PreflightWithFiles> {
  return invoke<PreflightWithFiles>("inspect_host_paths", { paths });
}

export async function inspectUploadedFiles(files: StagedUploadFile[]): Promise<PreflightWithFiles> {
  return invoke<PreflightWithFiles>("inspect_uploaded_files", { files });
}

export async function getSystemCapabilities(): Promise<SystemCapabilities> {
  return invoke<SystemCapabilities>("get_system_capabilities");
}

export async function getComputeMetrics(): Promise<ComputeMetrics> {
  return invoke<ComputeMetrics>("get_compute_metrics");
}

export async function checkVmReadiness(): Promise<VmReadiness> {
  return invoke<VmReadiness>("check_vm_readiness");
}

export async function bootstrapVmImage(): Promise<VmReadiness> {
  return invoke<VmReadiness>("bootstrap_vm_image");
}

export async function startSandbox(params: {
  paths: string[];
  uploadedFiles: StagedUploadFile[];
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
  extraPipPackages?: string[];
  pysexeCapsulePath?: string | null;
  useBundledVenv?: boolean;
  useBundledVm?: boolean;
}): Promise<SessionStatus> {
  return invoke<SessionStatus>("start_sandbox", { request: params });
}

export async function rerunSandbox(params: {
  entrypoint: string;
  networkPolicy: NetworkPolicy;
  allowedDomains: string[];
  pythonVersion: string;
  systemPackages: string[];
  cliArgs: string;
  envVars: [string, string][];
  maxRuntimeSec: number;
  enableHttpsDecrypt: boolean;
  enableHoneypot: boolean;
  sinkholeRules: SinkholeRule[];
  extraPipPackages?: string[];
  pysexeCapsulePath?: string | null;
  useBundledVenv?: boolean;
  useBundledVm?: boolean;
}): Promise<SessionStatus> {
  return invoke<SessionStatus>("rerun_sandbox", { request: params });
}

export async function pauseSandbox(): Promise<void> {
  return invoke<void>("pause_sandbox");
}

export async function resumeSandbox(): Promise<void> {
  return invoke<void>("resume_sandbox");
}

export async function sendSandboxStdin(input: string): Promise<void> {
  return invoke<void>("send_sandbox_stdin", { input });
}

export async function runSandboxShell(command: string): Promise<void> {
  return invoke<void>("run_sandbox_shell", { command });
}

export async function openSandboxTerminal(title?: string): Promise<TermInfo> {
  return invoke<TermInfo>("open_sandbox_terminal", { title });
}

export async function sendSandboxTerminalInput(termId: string, data: string): Promise<void> {
  return invoke<void>("send_sandbox_terminal_input", { termId, data });
}

export async function resizeSandboxTerminal(termId: string, rows: number, cols: number): Promise<void> {
  return invoke<void>("resize_sandbox_terminal", { termId, rows, cols });
}

export async function closeSandboxTerminal(termId: string): Promise<void> {
  return invoke<void>("close_sandbox_terminal", { termId });
}

export async function createSandboxFolder(path: string): Promise<SandboxFileEntry[]> {
  return invoke<SandboxFileEntry[]>("create_sandbox_folder", { path });
}

export async function setLiveNetworkPolicy(
  networkPolicy: NetworkPolicy,
  allowedDomains: string[],
): Promise<SessionStatus> {
  return invoke<SessionStatus>("set_live_network_policy", { networkPolicy, allowedDomains });
}

export async function scanProcessMemory(pid: number, query: string): Promise<MemoryScanMatch[]> {
  return invoke<MemoryScanMatch[]>("scan_process_memory", { pid, query });
}

export async function saveBase64File(destinationPath: string, contentB64: string): Promise<void> {
  return invoke<void>("save_base64_file", { destinationPath, contentB64 });
}

export async function saveTextFile(destinationPath: string, content: string): Promise<void> {
  return invoke<void>("save_text_file", { destinationPath, content });
}

export async function captureGuiWindow(winId: string): Promise<CapturedWindowEndpoint> {
  return invoke<CapturedWindowEndpoint>("capture_gui_window", { winId });
}

export async function focusGuiWindow(winId: string): Promise<void> {
  return invoke<void>("focus_gui_window", { winId });
}

export async function pushFilesToSandbox(params: {
  paths: string[];
  uploadedFiles: StagedUploadFile[];
}): Promise<SandboxFileEntry[]> {
  return invoke<SandboxFileEntry[]>("push_files_to_sandbox", { request: params });
}

export async function writeSandboxFile(path: string, content: string): Promise<SandboxFileEntry[]> {
  return invoke<SandboxFileEntry[]>("write_sandbox_file", { path, content });
}

export async function writeSandboxFileB64(
  path: string,
  contentB64: string,
): Promise<SandboxFileEntry[]> {
  return invoke<SandboxFileEntry[]>("write_sandbox_file_b64", { path, contentB64 });
}

export async function listSandboxFiles(): Promise<SandboxFileEntry[]> {
  return invoke<SandboxFileEntry[]>("list_sandbox_files");
}

export async function previewSandboxFile(path: string): Promise<FileContentPreview> {
  return invoke<FileContentPreview>("preview_sandbox_file", { path });
}

export async function previewStagedFile(params: {
  paths: string[];
  uploadedFiles: StagedUploadFile[];
  path: string;
}): Promise<FileContentPreview> {
  return invoke<FileContentPreview>("preview_staged_file", params);
}

export async function pullSandboxFile(sandboxPath: string, destinationPath: string): Promise<void> {
  return invoke<void>("pull_sandbox_file", { sandboxPath, destinationPath });
}

export async function exportCreatedZip(destinationPath: string): Promise<number> {
  return invoke<number>("export_created_zip", { destinationPath });
}

export async function inspectProcessMemory(
  pid: number,
  addressRange: string,
  filterQuery: string,
): Promise<MemoryInspectResult> {
  return invoke<MemoryInspectResult>("inspect_process_memory", {
    pid,
    addressRange,
    filterQuery,
  });
}

export async function dumpMemorySnapshot(): Promise<MemorySnapshot> {
  return invoke<MemorySnapshot>("get_memory_snapshot");
}

export async function exportPcap(destinationPath: string): Promise<number> {
  return invoke<number>("export_pcap", { destinationPath });
}

export async function getHostWifiBridgeStatus(): Promise<HostWifiBridgeStatus> {
  return invoke<HostWifiBridgeStatus>("get_host_wifi_bridge_status");
}

export async function setHostWifiBridge(enabled: boolean): Promise<HostWifiBridgeStatus> {
  return invoke<HostWifiBridgeStatus>("set_host_wifi_bridge", { enabled });
}

export async function getHostHardwareBridgeStatus(): Promise<HostHardwareBridgeStatus> {
  return invoke<HostHardwareBridgeStatus>("get_host_hardware_bridge_status");
}

export async function setHostHardwareBridge(enabled: boolean): Promise<HostHardwareBridgeStatus> {
  return invoke<HostHardwareBridgeStatus>("set_host_hardware_bridge", { enabled });
}

export async function listSandboxSnapshots(): Promise<SandboxSnapshotInfo[]> {
  return invoke<SandboxSnapshotInfo[]>("list_sandbox_snapshots");
}

export async function createSandboxSnapshot(label?: string): Promise<SandboxSnapshotInfo[]> {
  return invoke<SandboxSnapshotInfo[]>("create_sandbox_snapshot", { label });
}

export async function restoreSandboxSnapshot(snapshotId: string): Promise<SandboxFileEntry[]> {
  return invoke<SandboxFileEntry[]>("restore_sandbox_snapshot", { snapshotId });
}

export async function listSandboxPipPackages(): Promise<PipPackageInfo[]> {
  return invoke<PipPackageInfo[]>("list_sandbox_pip_packages");
}

export async function installSandboxPipPackages(packages: string[]): Promise<void> {
  return invoke<void>("install_sandbox_pip_packages", { packages });
}

export async function inspectSqliteFile(params: {
  path: string;
  paths: string[];
  uploadedFiles: StagedUploadFile[];
  sql?: string;
}): Promise<SqliteInspectResponse> {
  return invoke<SqliteInspectResponse>("inspect_sqlite_file", params);
}

export async function inspectArchiveFile(params: {
  path: string;
  paths: string[];
  uploadedFiles: StagedUploadFile[];
}): Promise<ArchiveEntryInfo[]> {
  return invoke<ArchiveEntryInfo[]>("inspect_archive_file", params);
}

export async function searchSandboxProject(params: {
  query: string;
  paths: string[];
  uploadedFiles: StagedUploadFile[];
}): Promise<ProjectSearchMatch[]> {
  return invoke<ProjectSearchMatch[]>("search_sandbox_project", params);
}

export async function deleteSandboxPath(path: string): Promise<SandboxFileEntry[]> {
  return invoke<SandboxFileEntry[]>("delete_sandbox_path", { path });
}

export async function renameSandboxPath(oldPath: string, newPath: string): Promise<SandboxFileEntry[]> {
  return invoke<SandboxFileEntry[]>("rename_sandbox_path", { oldPath, newPath });
}

export async function materializeStagedFiles(
  paths: string[],
  uploadedFiles: StagedUploadFile[],
): Promise<StagedUploadFile[]> {
  return invoke<StagedUploadFile[]>("materialize_staged_files", { paths, uploadedFiles });
}

export async function createPysexeCapsule(params: {
  capsulePath: string;
  name: string;
  config: PysexeConfig;
  sandboxState: PysexeStateSnapshot;
  paths: string[];
  uploadedFiles: StagedUploadFile[];
  revisionNote: string;
  saveSnapshotLabel?: string | null;
}): Promise<PysexeSaveResult> {
  return invoke<PysexeSaveResult>("create_pysexe_capsule", params);
}

export async function updatePysexeCapsule(params: {
  capsulePath: string;
  config: PysexeConfig;
  sandboxState: PysexeStateSnapshot;
  paths: string[];
  uploadedFiles: StagedUploadFile[];
  revisionNote: string;
  saveSnapshotLabel?: string | null;
}): Promise<PysexeSaveResult> {
  return invoke<PysexeSaveResult>("update_pysexe_capsule", params);
}

export async function loadPysexeCapsule(capsulePath: string): Promise<PysexeLoadResponse> {
  return invoke<PysexeLoadResponse>("load_pysexe_capsule", { capsulePath });
}

export async function restorePysexeSnapshot(
  capsulePath: string,
  snapshotId: string,
): Promise<PysexeLoadResponse> {
  return invoke<PysexeLoadResponse>("restore_pysexe_snapshot", { capsulePath, snapshotId });
}

export async function takePendingPysexeOpens(): Promise<string[]> {
  return invoke<string[]>("take_pending_pysexe_opens");
}

export async function stopAndWipeSandbox(): Promise<SessionStatus> {
  return invoke<SessionStatus>("stop_and_wipe_sandbox");
}

export async function subscribeDragDrop(handlers: {
  onHover: (hovering: boolean) => void;
  onDropPaths: (paths: string[]) => void;
}): Promise<() => void> {
  if (!isTauri()) return () => {};
  const unlisten = await getCurrentWebview().onDragDropEvent((event) => {
    if (event.payload.type === "enter" || event.payload.type === "over") {
      handlers.onHover(true);
    } else if (event.payload.type === "leave") {
      handlers.onHover(false);
    } else if (event.payload.type === "drop") {
      handlers.onHover(false);
      if (event.payload.paths.length > 0) {
        handlers.onDropPaths(event.payload.paths);
      }
    }
  });
  return unlisten;
}

export async function subscribeSandboxEvents(handlers: {
  onConsole: (line: ConsoleLine) => void;
  onPacket: (pkt: PacketEvent) => void;
  onHttp?: (evt: HttpTrafficEvent) => void;
  onGuiWindows?: (wins: GuiWindowInfo[]) => void;
  onTermOutput?: (evt: TermOutputEvent) => void;
  onMemory: (mem: MemorySnapshot) => void;
  onFsEvent: (evt: FsEvent) => void;
  onFilesUpdated: (files: SandboxFileEntry[]) => void;
  onStatus: (status: SessionStatus) => void;
  onOpenPysexe?: (capsulePath: string) => void;
}): Promise<() => void> {
  if (!isTauri()) return () => {};
  const unlisteners: UnlistenFn[] = await Promise.all([
    listen<ConsoleLine>("sandbox://console", (e) => handlers.onConsole(e.payload)),
    listen<PacketEvent>("sandbox://packet", (e) => handlers.onPacket(e.payload)),
    listen<HttpTrafficEvent>("sandbox://http", (e) => handlers.onHttp?.(e.payload)),
    listen<GuiWindowInfo[]>("sandbox://gui_windows", (e) => handlers.onGuiWindows?.(e.payload)),
    listen<TermOutputEvent>("sandbox://term_output", (e) => handlers.onTermOutput?.(e.payload)),
    listen<MemorySnapshot>("sandbox://memory", (e) => handlers.onMemory(e.payload)),
    listen<FsEvent>("sandbox://fs", (e) => handlers.onFsEvent(e.payload)),
    listen<SandboxFileEntry[]>("sandbox://files", (e) => handlers.onFilesUpdated(e.payload)),
    listen<SessionStatus>("sandbox://status", (e) => handlers.onStatus(e.payload)),
    listen<string>("sandbox://open_pysexe", (e) => handlers.onOpenPysexe?.(e.payload)),
  ]);
  return () => {
    for (const unlisten of unlisteners) unlisten();
  };
}
