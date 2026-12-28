use std::{fs, sync::Arc};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::Utc;
use tauri::{AppHandle, Emitter, State};
use tokio::sync::{Mutex, Notify, RwLock};

use crate::{
    capabilities::detect_capabilities,
    engine::{
        SandboxSession, StartRunOptions, agent_export_venv_to_file,
        docker_session::{DockerSandboxSession, wipe_all_docker_artifacts},
        vm_session::VmSandboxSession,
    },
    host_hardware_bridge::{HostHardwareBridgeController, HostHardwareBridgeStatus},
    host_wifi_bridge::{HostWifiBridgeController, HostWifiBridgeStatus},
    inspector::{analyze_project, collect_staged_files, staged_entries_preview},
    models::{
        ArchiveEntryInfo, CapturedWindowEndpoint, ComputeMetrics, ConsoleLine, EngineMode,
        FileContentPreview, MemoryInspectResult, MemoryScanMatch, MemorySnapshot, NetworkPolicy,
        PacketEvent, PipPackageInfo, PreflightWithFiles, ProjectSearchMatch, PushFilesRequest,
        PysexeConfig, PysexeLoadResponse, PysexeSaveResult, PysexeStateSnapshot,
        RerunSandboxRequest, ResolvedEngine, SandboxFileEntry, SandboxSnapshotInfo, SessionStatus,
        SqliteInspectResponse, StagedUploadFile, StartSandboxRequest, SystemCapabilities, TermInfo,
        VmReadiness,
    },
    monitor::{
        build_file_preview, export_packets_as_pcap, inspect_sqlite_bytes, inspect_zip_bytes,
        write_stored_zip,
    },
    pysexe::{
        PysexeRuntimeBundle, create_pysexe_file, extract_bundled_vm_to_temp, is_pysexe_bloat_path,
        load_pysexe_file, restore_pysexe_snapshot as restore_pysexe_snapshot_file,
        update_pysexe_file,
    },
    vm_driver::bootstrap,
};

impl Default for SessionStatus {
    fn default() -> Self {
        Self {
            running: false,
            paused: false,
            phase: "idle".to_string(),
            phase_detail: "Idle — zero host state".to_string(),
            exit_code: None,
            engine: None,
            network_policy: NetworkPolicy::PackagesThenOffline,
            network_currently_active: false,
            gpu_active: false,
            web_ui_port: None,
            web_ui_ports: vec![],
            vnc_ws_port: None,
        }
    }
}

pub struct SandboxState {
    pub session: RwLock<Option<Box<dyn SandboxSession>>>,
    pub packets: Arc<Mutex<Vec<PacketEvent>>>,
    pub status: Mutex<SessionStatus>,
    pub wipe_notify: Arc<Notify>,
    pub wifi_bridge: Arc<Mutex<HostWifiBridgeController>>,
    pub hw_bridge: Arc<Mutex<HostHardwareBridgeController>>,
    pub pending_open_pysexe: Mutex<Vec<String>>,
}

impl Default for SandboxState {
    fn default() -> Self {
        Self {
            session: RwLock::new(None),
            packets: Arc::new(Mutex::new(Vec::new())),
            status: Mutex::new(SessionStatus::default()),
            wipe_notify: Arc::new(Notify::new()),
            wifi_bridge: Arc::new(Mutex::new(HostWifiBridgeController::default())),
            hw_bridge: Arc::new(Mutex::new(HostHardwareBridgeController::default())),
            pending_open_pysexe: Mutex::new(Vec::new()),
        }
    }
}

#[tauri::command]
pub async fn get_system_capabilities() -> Result<SystemCapabilities, String> {
    Ok(detect_capabilities())
}

#[tauri::command]
pub async fn inspect_host_paths(paths: Vec<String>) -> Result<PreflightWithFiles, String> {
    let files = collect_staged_files(&paths, &[])?;
    let report = analyze_project(&files);
    let entries = staged_entries_preview(&files);
    Ok(PreflightWithFiles {
        report,
        files: entries,
    })
}

#[tauri::command]
pub async fn inspect_uploaded_files(files: Vec<StagedUploadFile>) -> Result<PreflightWithFiles, String> {
    let collected = collect_staged_files(&[], &files)?;
    let report = analyze_project(&collected);
    let entries = staged_entries_preview(&collected);
    Ok(PreflightWithFiles {
        report,
        files: entries,
    })
}

#[tauri::command]
pub async fn check_vm_readiness() -> Result<VmReadiness, String> {
    Ok(bootstrap::check_vm_readiness())
}

#[tauri::command]
pub async fn bootstrap_vm_image(app: AppHandle) -> Result<VmReadiness, String> {
    bootstrap::bootstrap_vm_image(&app).await
}

#[tauri::command]
pub async fn start_sandbox(
    app: AppHandle,
    state: State<'_, SandboxState>,
    request: StartSandboxRequest,
) -> Result<SessionStatus, String> {
    let files = collect_staged_files(&request.paths, &request.uploaded_files)?;
    let _report = analyze_project(&files);
    let caps = detect_capabilities();

    let engine = match request.engine_mode {
        EngineMode::EphemeralVm => ResolvedEngine::EphemeralVm,
        EngineMode::Docker => ResolvedEngine::Docker,
    };

    bootstrap::clear_capsule_vm_dir_override();
    if engine == ResolvedEngine::EphemeralVm
        && request.use_bundled_vm
        && let Some(ref cap_path) = request.pysexe_capsule_path
    {
        let cap = std::path::PathBuf::from(cap_path);
        if let Some(extracted_vm_dir) = tokio::task::spawn_blocking(move || extract_bundled_vm_to_temp(&cap))
            .await
            .map_err(|e| format!("VM extraction task panicked: {e}"))??
        {
            bootstrap::set_capsule_vm_dir_override(Some(extracted_vm_dir));
        }
    }

    state.packets.lock().await.clear();

    let mut session: Box<dyn SandboxSession> = match engine {
        ResolvedEngine::EphemeralVm => Box::new(VmSandboxSession::new(Arc::clone(&state.packets))),
        ResolvedEngine::Docker => Box::new(DockerSandboxSession::new(Arc::clone(&state.packets))),
    };

    let wipe_notify = Arc::clone(&state.wipe_notify);
    session.push_files(files).await?;
    let app_for_exec = app.clone();
    let options = StartRunOptions {
        allowed_domains: request.allowed_domains,
        python_version: request.python_version,
        system_packages: request.system_packages,
        cli_args: request.cli_args,
        env_vars: request.env_vars,
        max_runtime_sec: request.max_runtime_sec,
        enable_https_decrypt: request.enable_https_decrypt,
        enable_honeypot: request.enable_honeypot,
        sinkhole_rules: request.sinkhole_rules,
        extra_pip_packages: request.extra_pip_packages,
        pysexe_capsule_path: request.pysexe_capsule_path,
        use_bundled_venv: request.use_bundled_venv,
    };
    let exec_result = tokio::select! {
        res = session.start_execution(
            app_for_exec,
            &request.entrypoint,
            request.network_policy,
            request.ram_limit_mb,
            request.enable_gpu,
            options,
        ) => res,
        _ = wipe_notify.notified() => {
            let _ = session.wipe_and_stop().await;
            return Err("Sandbox stopped and wiped by user.".to_string());
        }
    };
    let (web_ui_port, vnc_ws_port) = exec_result?;

    let gpu_active = engine == ResolvedEngine::Docker && request.enable_gpu && caps.docker_gpu_runtime;

    let status = SessionStatus {
        running: true,
        paused: false,
        phase: "starting".to_string(),
        phase_detail: "Preparing isolated environment & packages...".to_string(),
        exit_code: None,
        engine: Some(engine),
        network_policy: request.network_policy,
        network_currently_active: request.network_policy != NetworkPolicy::Offline,
        gpu_active,
        web_ui_port,
        web_ui_ports: web_ui_port.into_iter().collect(),
        vnc_ws_port,
    };

    *state.session.write().await = Some(session);
    *state.status.lock().await = status.clone();
    let _ = app.emit("sandbox://status", status.clone());
    Ok(status)
}

#[tauri::command]
pub async fn push_files_to_sandbox(
    state: State<'_, SandboxState>,
    request: PushFilesRequest,
) -> Result<Vec<SandboxFileEntry>, String> {
    let files = collect_staged_files(&request.paths, &request.uploaded_files)?;
    let guard = state.session.read().await;
    let session = guard
        .as_ref()
        .ok_or_else(|| "No active sandbox session".to_string())?;
    session.push_files_live(files).await?;
    session.list_files().await
}

#[tauri::command]
pub async fn list_sandbox_files(state: State<'_, SandboxState>) -> Result<Vec<SandboxFileEntry>, String> {
    let guard = state.session.read().await;
    let Some(session) = guard.as_ref() else {
        return Ok(Vec::new());
    };
    session.list_files().await
}

#[tauri::command]
pub async fn preview_sandbox_file(
    state: State<'_, SandboxState>,
    path: String,
) -> Result<FileContentPreview, String> {
    let guard = state.session.read().await;
    let session = guard
        .as_ref()
        .ok_or_else(|| "No active sandbox session".to_string())?;
    let bytes = session.read_file(&path).await?;
    Ok(build_file_preview(&path, &bytes))
}

#[tauri::command]
pub async fn preview_staged_file(
    paths: Vec<String>,
    uploaded_files: Vec<StagedUploadFile>,
    path: String,
) -> Result<FileContentPreview, String> {
    let clean_target = path.trim_start_matches('/').replace('\\', "/");
    let files = collect_staged_files(&paths, &uploaded_files)?;
    let (_, bytes) = files
        .into_iter()
        .find(|(rel, _)| rel == &clean_target)
        .ok_or_else(|| format!("Staged file not found: {clean_target}"))?;
    Ok(build_file_preview(&clean_target, &bytes))
}

#[tauri::command]
pub async fn pull_sandbox_file(
    state: State<'_, SandboxState>,
    sandbox_path: String,
    destination_path: String,
) -> Result<(), String> {
    let guard = state.session.read().await;
    let session = guard
        .as_ref()
        .ok_or_else(|| "No active sandbox session".to_string())?;
    let bytes = session.read_file(&sandbox_path).await?;
    fs::write(&destination_path, bytes)
        .map_err(|e| format!("Failed to save pulled file to {destination_path}: {e}"))
}

#[tauri::command]
pub async fn get_memory_snapshot(state: State<'_, SandboxState>) -> Result<MemorySnapshot, String> {
    let guard = state.session.read().await;
    let session = guard
        .as_ref()
        .ok_or_else(|| "No active sandbox session".to_string())?;
    session.memory_snapshot().await
}

#[tauri::command]
pub async fn get_compute_metrics(state: State<'_, SandboxState>) -> Result<ComputeMetrics, String> {
    let caps = detect_capabilities();
    let status = state.status.lock().await.clone();
    let guard = state.session.read().await;
    if let Some(session) = guard.as_ref() {
        let snap = session.memory_snapshot().await?;
        Ok(ComputeMetrics {
            timestamp: snap.timestamp,
            engine: status.engine,
            gpu_attached: status.gpu_active || snap.gpu.as_ref().is_some_and(|g| g.available),
            cpu_percent: snap.cpu_percent.unwrap_or(0.0),
            cpu_cores: caps.cpu_cores,
            ram_used_mb: snap.used_ram_mb,
            ram_total_mb: snap.total_ram_mb,
            process_count: snap.processes.len(),
            gpu: snap.gpu,
        })
    } else {
        Ok(ComputeMetrics {
            timestamp: Utc::now().format("%H:%M:%S").to_string(),
            engine: None,
            gpu_attached: false,
            cpu_percent: 0.0,
            cpu_cores: caps.cpu_cores,
            ram_used_mb: 0,
            ram_total_mb: 0,
            process_count: 0,
            gpu: None,
        })
    }
}

#[tauri::command]
pub async fn inspect_process_memory(
    state: State<'_, SandboxState>,
    pid: u32,
    address_range: String,
    filter_query: String,
) -> Result<MemoryInspectResult, String> {
    let guard = state.session.read().await;
    let session = guard
        .as_ref()
        .ok_or_else(|| "No active sandbox session".to_string())?;
    session
        .inspect_memory_region(pid, &address_range, &filter_query)
        .await
}

#[tauri::command]
pub async fn rerun_sandbox(
    app: AppHandle,
    state: State<'_, SandboxState>,
    request: RerunSandboxRequest,
) -> Result<SessionStatus, String> {
    let guard = state.session.read().await;
    let session = guard
        .as_ref()
        .ok_or_else(|| "No booted sandbox session available for warm re-run".to_string())?;
    let options = StartRunOptions {
        allowed_domains: request.allowed_domains,
        python_version: request.python_version,
        system_packages: request.system_packages,
        cli_args: request.cli_args,
        env_vars: request.env_vars,
        max_runtime_sec: request.max_runtime_sec,
        enable_https_decrypt: request.enable_https_decrypt,
        enable_honeypot: request.enable_honeypot,
        sinkhole_rules: request.sinkhole_rules,
        extra_pip_packages: request.extra_pip_packages,
        pysexe_capsule_path: None,
        use_bundled_venv: false,
    };
    let (web_ui_port, vnc_ws_port) = session
        .rerun_execution(&request.entrypoint, request.network_policy, options)
        .await?;
    let mut status = state.status.lock().await.clone();
    status.running = true;
    status.paused = false;
    status.phase = "running".to_string();
    status.phase_detail = format!("Warm re-run: {}", request.entrypoint);
    status.exit_code = None;
    status.network_policy = request.network_policy;
    status.network_currently_active = request.network_policy != NetworkPolicy::Offline;
    if web_ui_port.is_some() {
        status.web_ui_port = web_ui_port;
        if let Some(p) = web_ui_port {
            if !status.web_ui_ports.contains(&p) {
                status.web_ui_ports.push(p);
            }
        }
    }
    if vnc_ws_port.is_some() {
        status.vnc_ws_port = vnc_ws_port;
    }
    *state.status.lock().await = status.clone();
    let _ = app.emit("sandbox://status", status.clone());
    Ok(status)
}

#[tauri::command]
pub async fn pause_sandbox(state: State<'_, SandboxState>) -> Result<(), String> {
    let guard = state.session.read().await;
    let session = guard
        .as_ref()
        .ok_or_else(|| "No active sandbox session".to_string())?;
    session.pause_execution().await
}

#[tauri::command]
pub async fn resume_sandbox(state: State<'_, SandboxState>) -> Result<(), String> {
    let guard = state.session.read().await;
    let session = guard
        .as_ref()
        .ok_or_else(|| "No active sandbox session".to_string())?;
    session.resume_execution().await
}

#[tauri::command]
pub async fn send_sandbox_stdin(
    state: State<'_, SandboxState>,
    input: String,
) -> Result<(), String> {
    let guard = state.session.read().await;
    let session = guard
        .as_ref()
        .ok_or_else(|| "No active sandbox session".to_string())?;
    session.send_stdin(&input).await
}

#[tauri::command]
pub async fn run_sandbox_shell(
    state: State<'_, SandboxState>,
    command: String,
) -> Result<(), String> {
    let guard = state.session.read().await;
    let session = guard
        .as_ref()
        .ok_or_else(|| "No active sandbox session".to_string())?;
    session.run_shell_command(&command).await
}

#[tauri::command]
pub async fn open_sandbox_terminal(
    state: State<'_, SandboxState>,
    title: Option<String>,
) -> Result<TermInfo, String> {
    let guard = state.session.read().await;
    let session = guard
        .as_ref()
        .ok_or_else(|| "No active sandbox session".to_string())?;
    session.open_terminal(title.as_deref()).await
}

#[tauri::command]
pub async fn send_sandbox_terminal_input(
    state: State<'_, SandboxState>,
    term_id: String,
    data: String,
) -> Result<(), String> {
    let guard = state.session.read().await;
    let session = guard
        .as_ref()
        .ok_or_else(|| "No active sandbox session".to_string())?;
    session.send_terminal_input(&term_id, &data).await
}

#[tauri::command]
pub async fn close_sandbox_terminal(
    state: State<'_, SandboxState>,
    term_id: String,
) -> Result<(), String> {
    let guard = state.session.read().await;
    let session = guard
        .as_ref()
        .ok_or_else(|| "No active sandbox session".to_string())?;
    session.close_terminal(&term_id).await
}

#[tauri::command]
pub async fn capture_gui_window(
    state: State<'_, SandboxState>,
    win_id: String,
) -> Result<CapturedWindowEndpoint, String> {
    let guard = state.session.read().await;
    let session = guard
        .as_ref()
        .ok_or_else(|| "No active sandbox session".to_string())?;
    session.capture_gui_window(&win_id).await
}

#[tauri::command]
pub async fn focus_gui_window(
    state: State<'_, SandboxState>,
    win_id: String,
) -> Result<(), String> {
    let guard = state.session.read().await;
    let session = guard
        .as_ref()
        .ok_or_else(|| "No active sandbox session".to_string())?;
    session.focus_gui_window(&win_id).await
}

#[tauri::command]
pub async fn resize_sandbox_terminal(
    state: State<'_, SandboxState>,
    term_id: String,
    rows: u16,
    cols: u16,
) -> Result<(), String> {
    let guard = state.session.read().await;
    let session = guard
        .as_ref()
        .ok_or_else(|| "No active sandbox session".to_string())?;
    session.resize_terminal(&term_id, rows, cols).await
}

#[tauri::command]
pub async fn create_sandbox_folder(
    state: State<'_, SandboxState>,
    path: String,
) -> Result<Vec<SandboxFileEntry>, String> {
    let guard = state.session.read().await;
    let session = guard
        .as_ref()
        .ok_or_else(|| "No active sandbox session".to_string())?;
    session.create_folder(&path).await?;
    session.list_files().await
}

#[tauri::command]
pub async fn set_live_network_policy(
    app: AppHandle,
    state: State<'_, SandboxState>,
    network_policy: NetworkPolicy,
    allowed_domains: Vec<String>,
) -> Result<SessionStatus, String> {
    {
        let guard = state.session.read().await;
        let session = guard
            .as_ref()
            .ok_or_else(|| "No active sandbox session".to_string())?;
        session.set_network_policy(network_policy, allowed_domains).await?;
    }
    if network_policy != NetworkPolicy::HostNetwork {
        state.wifi_bridge.lock().await.stop();
        state.hw_bridge.lock().await.stop();
    }
    let mut status = state.status.lock().await.clone();
    status.network_policy = network_policy;
    status.network_currently_active = network_policy != NetworkPolicy::Offline;
    *state.status.lock().await = status.clone();
    let _ = app.emit("sandbox://status", status.clone());
    Ok(status)
}

#[tauri::command]
pub async fn scan_process_memory(
    state: State<'_, SandboxState>,
    pid: u32,
    query: String,
) -> Result<Vec<MemoryScanMatch>, String> {
    let guard = state.session.read().await;
    let session = guard
        .as_ref()
        .ok_or_else(|| "No active sandbox session".to_string())?;
    session.scan_memory(pid, &query).await
}

#[tauri::command]
pub async fn save_base64_file(destination_path: String, content_b64: String) -> Result<(), String> {
    let bytes = BASE64
        .decode(content_b64.as_bytes())
        .map_err(|e| format!("Invalid base64 payload: {e}"))?;
    fs::write(&destination_path, bytes)
        .map_err(|e| format!("Failed to save file to {destination_path}: {e}"))
}

#[tauri::command]
pub async fn save_text_file(destination_path: String, content: String) -> Result<(), String> {
    fs::write(&destination_path, content)
        .map_err(|e| format!("Failed to save report to {destination_path}: {e}"))
}

#[tauri::command]
pub async fn write_sandbox_file(
    state: State<'_, SandboxState>,
    path: String,
    content: String,
) -> Result<Vec<SandboxFileEntry>, String> {
    let guard = state.session.read().await;
    let session = guard
        .as_ref()
        .ok_or_else(|| "No active sandbox session".to_string())?;
    session.write_file(&path, content.into_bytes()).await?;
    session.list_files().await
}

#[tauri::command]
pub async fn write_sandbox_file_b64(
    state: State<'_, SandboxState>,
    path: String,
    content_b64: String,
) -> Result<Vec<SandboxFileEntry>, String> {
    let bytes = BASE64
        .decode(content_b64.as_bytes())
        .map_err(|e| format!("Invalid base64 file content: {e}"))?;
    let guard = state.session.read().await;
    let session = guard
        .as_ref()
        .ok_or_else(|| "No active sandbox session".to_string())?;
    session.write_file(&path, bytes).await?;
    session.list_files().await
}

#[tauri::command]
pub async fn export_created_zip(
    state: State<'_, SandboxState>,
    destination_path: String,
) -> Result<usize, String> {
    let guard = state.session.read().await;
    let session = guard
        .as_ref()
        .ok_or_else(|| "No active sandbox session".to_string())?;
    let all_entries = session.list_files().await?;
    let mut created_or_modified = Vec::new();
    for entry in all_entries {
        if entry.is_dir || entry.origin != "generated" || entry.path.contains("__pycache__") {
            continue;
        }
        if let Ok(bytes) = session.read_file(&entry.path).await {
            created_or_modified.push((entry.path, bytes));
        }
    }
    if created_or_modified.is_empty() {
        return Err("No newly created or modified sandbox files to export yet.".to_string());
    }
    write_stored_zip(&created_or_modified, std::path::Path::new(&destination_path))
}

#[tauri::command]
pub async fn export_pcap(state: State<'_, SandboxState>, destination_path: String) -> Result<usize, String> {
    let packets = state.packets.lock().await;
    export_packets_as_pcap(&packets, std::path::Path::new(&destination_path))
}

#[tauri::command]
pub async fn get_host_wifi_bridge_status(
    state: State<'_, SandboxState>,
) -> Result<HostWifiBridgeStatus, String> {
    Ok(state.wifi_bridge.lock().await.status().await)
}

#[tauri::command]
pub async fn set_host_wifi_bridge(
    app: AppHandle,
    state: State<'_, SandboxState>,
    enabled: bool,
) -> Result<HostWifiBridgeStatus, String> {
    let bridge_status = {
        let mut ctrl = state.wifi_bridge.lock().await;
        if enabled {
            ctrl.start().await?
        } else {
            ctrl.stop()
        }
    };
    let _ = app.emit(
        "sandbox://console",
        ConsoleLine {
            timestamp: Utc::now().format("%H:%M:%S").to_string(),
            stream: "system".to_string(),
            text: bridge_status.note.clone(),
        },
    );
    Ok(bridge_status)
}

#[tauri::command]
pub async fn get_host_hardware_bridge_status(
    state: State<'_, SandboxState>,
) -> Result<HostHardwareBridgeStatus, String> {
    Ok(state.hw_bridge.lock().await.status())
}

#[tauri::command]
pub async fn set_host_hardware_bridge(
    app: AppHandle,
    state: State<'_, SandboxState>,
    enabled: bool,
) -> Result<HostHardwareBridgeStatus, String> {
    let st = {
        let mut ctrl = state.hw_bridge.lock().await;
        if enabled {
            ctrl.start().await?
        } else {
            ctrl.stop()
        }
    };
    let _ = app.emit(
        "sandbox://console",
        ConsoleLine {
            timestamp: Utc::now().format("%H:%M:%S").to_string(),
            stream: "system".to_string(),
            text: st.note.clone(),
        },
    );
    Ok(st)
}

#[tauri::command]
pub async fn list_sandbox_snapshots(
    state: State<'_, SandboxState>,
) -> Result<Vec<SandboxSnapshotInfo>, String> {
    let guard = state.session.read().await;
    let session = guard.as_ref().ok_or_else(|| "No active sandbox session".to_string())?;
    session.snapshot_list().await
}

#[tauri::command]
pub async fn create_sandbox_snapshot(
    state: State<'_, SandboxState>,
    label: Option<String>,
) -> Result<Vec<SandboxSnapshotInfo>, String> {
    let guard = state.session.read().await;
    let session = guard.as_ref().ok_or_else(|| "No active sandbox session".to_string())?;
    session.snapshot_create(label.as_deref()).await
}

#[tauri::command]
pub async fn restore_sandbox_snapshot(
    state: State<'_, SandboxState>,
    snapshot_id: String,
) -> Result<Vec<SandboxFileEntry>, String> {
    let guard = state.session.read().await;
    let session = guard.as_ref().ok_or_else(|| "No active sandbox session".to_string())?;
    session.snapshot_restore(&snapshot_id).await?;
    session.list_files().await
}

#[tauri::command]
pub async fn list_sandbox_pip_packages(
    state: State<'_, SandboxState>,
) -> Result<Vec<PipPackageInfo>, String> {
    let guard = state.session.read().await;
    let session = guard.as_ref().ok_or_else(|| "No active sandbox session".to_string())?;
    session.pip_list().await
}

#[tauri::command]
pub async fn install_sandbox_pip_packages(
    state: State<'_, SandboxState>,
    packages: Vec<String>,
) -> Result<(), String> {
    let guard = state.session.read().await;
    let session = guard.as_ref().ok_or_else(|| "No active sandbox session".to_string())?;
    session.pip_install(packages).await
}

async fn resolve_file_bytes_for_inspector(
    state: &State<'_, SandboxState>,
    path: &str,
    paths: &[String],
    uploaded_files: &[StagedUploadFile],
) -> Result<Vec<u8>, String> {
    {
        let guard = state.session.read().await;
        if let Some(session) = guard.as_ref()
            && let Ok(bytes) = session.read_file(path).await
        {
            return Ok(bytes);
        }
    }
    let clean_target = path.trim_start_matches('/').replace('\\', "/");
    let files = collect_staged_files(paths, uploaded_files)?;
    files
        .into_iter()
        .find(|(rel, _)| rel == &clean_target)
        .map(|(_, b)| b)
        .ok_or_else(|| format!("File not found for inspection: {clean_target}"))
}

#[tauri::command]
pub async fn inspect_sqlite_file(
    state: State<'_, SandboxState>,
    path: String,
    paths: Vec<String>,
    uploaded_files: Vec<StagedUploadFile>,
    sql: Option<String>,
) -> Result<SqliteInspectResponse, String> {
    let bytes = resolve_file_bytes_for_inspector(&state, &path, &paths, &uploaded_files).await?;
    inspect_sqlite_bytes(&bytes, sql.as_deref())
}

#[tauri::command]
pub async fn inspect_archive_file(
    state: State<'_, SandboxState>,
    path: String,
    paths: Vec<String>,
    uploaded_files: Vec<StagedUploadFile>,
) -> Result<Vec<ArchiveEntryInfo>, String> {
    let bytes = resolve_file_bytes_for_inspector(&state, &path, &paths, &uploaded_files).await?;
    inspect_zip_bytes(&bytes)
}

#[tauri::command]
pub async fn search_sandbox_project(
    state: State<'_, SandboxState>,
    query: String,
    paths: Vec<String>,
    uploaded_files: Vec<StagedUploadFile>,
) -> Result<Vec<ProjectSearchMatch>, String> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return Ok(Vec::new());
    }
    let mut file_blobs: Vec<(String, Vec<u8>)> = Vec::new();
    let mut loaded_from_session = false;
    {
        let guard = state.session.read().await;
        if let Some(session) = guard.as_ref()
            && let Ok(entries) = session.list_files().await
        {
            loaded_from_session = true;
            for entry in entries {
                if entry.is_dir || entry.size > 1024 * 1024 || entry.path.contains("__pycache__") {
                    continue;
                }
                if let Ok(b) = session.read_file(&entry.path).await {
                    file_blobs.push((entry.path, b));
                }
            }
        }
    }
    if !loaded_from_session {
        file_blobs = collect_staged_files(&paths, &uploaded_files)?;
    }

    let mut matches = Vec::new();
    for (rel, bytes) in file_blobs {
        if bytes.len() > 1024 * 1024 || bytes[..bytes.len().min(4096)].contains(&0) {
            continue;
        }
        let Ok(txt) = std::str::from_utf8(&bytes) else {
            continue;
        };
        for (idx, line) in txt.lines().enumerate() {
            if let Some(col_byte) = line.to_lowercase().find(&q) {
                matches.push(ProjectSearchMatch {
                    path: rel.clone(),
                    line: idx + 1,
                    column: col_byte + 1,
                    text: line.chars().take(180).collect(),
                });
                if matches.len() >= 250 {
                    return Ok(matches);
                }
            }
        }
    }
    Ok(matches)
}

#[tauri::command]
pub async fn delete_sandbox_path(
    state: State<'_, SandboxState>,
    path: String,
) -> Result<Vec<SandboxFileEntry>, String> {
    let guard = state.session.read().await;
    let session = guard
        .as_ref()
        .ok_or_else(|| "No active sandbox session".to_string())?;
    session.delete_path(&path).await?;
    session.list_files().await
}

#[tauri::command]
pub async fn rename_sandbox_path(
    state: State<'_, SandboxState>,
    old_path: String,
    new_path: String,
) -> Result<Vec<SandboxFileEntry>, String> {
    let guard = state.session.read().await;
    let session = guard
        .as_ref()
        .ok_or_else(|| "No active sandbox session".to_string())?;
    session.rename_path(&old_path, &new_path).await?;
    session.list_files().await
}

#[tauri::command]
pub async fn materialize_staged_files(
    paths: Vec<String>,
    uploaded_files: Vec<StagedUploadFile>,
) -> Result<Vec<StagedUploadFile>, String> {
    let collected = collect_staged_files(&paths, &uploaded_files)?;
    Ok(collected
        .into_iter()
        .map(|(relative_path, bytes)| StagedUploadFile {
            relative_path,
            bytes,
        })
        .collect())
}

async fn gather_capsule_workspace_and_pip(
    state: &State<'_, SandboxState>,
    paths: &[String],
    uploaded_files: &[StagedUploadFile],
    config: &mut PysexeConfig,
    sandbox_state: &mut PysexeStateSnapshot,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut live_files: Option<Vec<(String, Vec<u8>)>> = None;
    {
        let guard = state.session.read().await;
        if let Some(session) = guard.as_ref()
            && let Ok(entries) = session.list_files().await
        {
            let mut collected = Vec::new();
            for entry in entries {
                if entry.is_dir || is_pysexe_bloat_path(&entry.path) {
                    continue;
                }
                if let Ok(bytes) = session.read_file(&entry.path).await {
                    sandbox_state
                        .file_origins
                        .entry(entry.path.clone())
                        .or_insert_with(|| entry.origin.clone());
                    collected.push((entry.path, bytes));
                }
            }
            if config.installed_pip_packages.is_empty()
                && let Ok(pip_list) = session.pip_list().await
            {
                config.installed_pip_packages = pip_list
                    .into_iter()
                    .map(|p| format!("{}=={}", p.name, p.version))
                    .collect();
            }
            live_files = Some(collected);
        }
    }

    match live_files {
        Some(files) => Ok(files),
        None => collect_staged_files(paths, uploaded_files),
    }
}

async fn build_runtime_bundle(
    state: &State<'_, SandboxState>,
    include_venv: bool,
    include_vm_image: bool,
    is_update: bool,
) -> Result<(PysexeRuntimeBundle, Option<std::path::PathBuf>), String> {
    let mut bundle = PysexeRuntimeBundle {
        venv_tar_gz_path: None,
        vm_image_dir: None,
        include_venv,
        include_vm_image,
    };
    let mut temp_venv: Option<std::path::PathBuf> = None;

    if include_venv {
        let maybe_port = {
            let guard = state.session.read().await;
            guard.as_ref().and_then(|s| s.agent_port())
        };
        if let Some(port) = maybe_port {
            let tmp_path = std::env::temp_dir().join(format!(
                "pysand-export-venv-{}-{}.tar.gz",
                std::process::id(),
                Utc::now().timestamp_millis()
            ));
            match agent_export_venv_to_file(port, &tmp_path).await {
                Ok(_) => {
                    bundle.venv_tar_gz_path = Some(tmp_path.clone());
                    temp_venv = Some(tmp_path);
                }
                Err(err) => {
                    let _ = fs::remove_file(&tmp_path);
                    if !is_update {
                        return Err(format!(
                            "Cannot bundle .venv yet: {err}. Run your project once with packages installed first."
                        ));
                    }
                }
            }
        } else if !is_update {
            return Err(
                "To bundle sandbox .venv into a new .pysexe, boot/run your project once so packages are installed."
                    .to_string(),
            );
        }
    }

    if include_vm_image {
        let dir = bootstrap::resolve_vm_image_dir();
        if dir.join("rootfs.qcow2").is_file() {
            bundle.vm_image_dir = Some(dir);
        } else if !is_update {
            return Err(format!(
                "No Linux VM image (rootfs.qcow2) found at {} to bundle into .pysexe.",
                dir.display()
            ));
        }
    }

    Ok((bundle, temp_venv))
}

#[tauri::command]
pub async fn create_pysexe_capsule(
    state: State<'_, SandboxState>,
    capsule_path: String,
    name: String,
    mut config: PysexeConfig,
    mut sandbox_state: PysexeStateSnapshot,
    paths: Vec<String>,
    uploaded_files: Vec<StagedUploadFile>,
    revision_note: String,
    save_snapshot_label: Option<String>,
) -> Result<PysexeSaveResult, String> {
    let files = gather_capsule_workspace_and_pip(
        &state,
        &paths,
        &uploaded_files,
        &mut config,
        &mut sandbox_state,
    )
    .await?;
    let (bundle, temp_venv) =
        build_runtime_bundle(&state, config.include_venv, config.include_vm_image, false).await?;

    let cap = std::path::PathBuf::from(&capsule_path);
    let res = tokio::task::spawn_blocking(move || {
        create_pysexe_file(
            &cap,
            name,
            config,
            sandbox_state,
            files,
            revision_note,
            save_snapshot_label,
            &bundle,
        )
    })
    .await
    .map_err(|e| format!("Failed creating .pysexe capsule: {e}"));

    if let Some(tmp) = temp_venv {
        let _ = fs::remove_file(tmp);
    }
    res?
}

#[tauri::command]
pub async fn update_pysexe_capsule(
    state: State<'_, SandboxState>,
    capsule_path: String,
    mut config: PysexeConfig,
    mut sandbox_state: PysexeStateSnapshot,
    paths: Vec<String>,
    uploaded_files: Vec<StagedUploadFile>,
    revision_note: String,
    save_snapshot_label: Option<String>,
) -> Result<PysexeSaveResult, String> {
    let files = gather_capsule_workspace_and_pip(
        &state,
        &paths,
        &uploaded_files,
        &mut config,
        &mut sandbox_state,
    )
    .await?;
    let (bundle, temp_venv) =
        build_runtime_bundle(&state, config.include_venv, config.include_vm_image, true).await?;

    let cap = std::path::PathBuf::from(&capsule_path);
    let res = tokio::task::spawn_blocking(move || {
        update_pysexe_file(
            &cap,
            config,
            sandbox_state,
            files,
            revision_note,
            save_snapshot_label,
            &bundle,
        )
    })
    .await
    .map_err(|e| format!("Failed updating .pysexe capsule: {e}"));

    if let Some(tmp) = temp_venv {
        let _ = fs::remove_file(tmp);
    }
    res?
}

#[tauri::command]
pub async fn load_pysexe_capsule(capsule_path: String) -> Result<PysexeLoadResponse, String> {
    load_pysexe_file(std::path::Path::new(&capsule_path))
}

#[tauri::command]
pub async fn restore_pysexe_snapshot(
    capsule_path: String,
    snapshot_id: String,
) -> Result<PysexeLoadResponse, String> {
    restore_pysexe_snapshot_file(std::path::Path::new(&capsule_path), &snapshot_id)
}

#[tauri::command]
pub async fn take_pending_pysexe_opens(state: State<'_, SandboxState>) -> Result<Vec<String>, String> {
    let mut guard = state.pending_open_pysexe.lock().await;
    Ok(std::mem::take(&mut *guard))
}

#[tauri::command]
pub async fn stop_and_wipe_sandbox(
    app: AppHandle,
    state: State<'_, SandboxState>,
) -> Result<SessionStatus, String> {
    state.wipe_notify.notify_waiters();
    state.wifi_bridge.lock().await.stop();
    state.hw_bridge.lock().await.stop();
    if let Ok(mut guard) = tokio::time::timeout(
        std::time::Duration::from_secs(7),
        state.session.write(),
    )
    .await
    {
        if let Some(mut session) = guard.take() {
            session.wipe_and_stop().await?;
        }
    }
    let docker_wipe_msg = wipe_all_docker_artifacts().await?;
    bootstrap::clear_capsule_vm_dir_override();
    let _ = app.emit(
        "sandbox://console",
        ConsoleLine {
            timestamp: Utc::now().format("%H:%M:%S").to_string(),
            stream: "system".to_string(),
            text: format!("Sandbox wiped from memory. {docker_wipe_msg}"),
        },
    );

    state.packets.lock().await.clear();
    let status = SessionStatus::default();
    *state.status.lock().await = status.clone();
    let _ = app.emit("sandbox://status", status.clone());
    Ok(status)
}
