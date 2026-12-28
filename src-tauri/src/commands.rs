use std::{fs, sync::Arc};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::Utc;
use tauri::{AppHandle, Emitter, State};
use tokio::sync::{Mutex, Notify, RwLock};

use crate::{
    capabilities::detect_capabilities,
    engine::{
        SandboxSession, StartRunOptions,
        docker_session::{DockerSandboxSession, wipe_all_docker_artifacts},
        vm_session::VmSandboxSession,
    },
    host_wifi_bridge::{HostWifiBridgeController, HostWifiBridgeStatus},
    inspector::{analyze_project, collect_staged_files, staged_entries_preview},
    models::{
        CapturedWindowEndpoint, ComputeMetrics, ConsoleLine, EngineMode, FileContentPreview,
        MemoryInspectResult, MemoryScanMatch, MemorySnapshot, NetworkPolicy, PacketEvent,
        PreflightWithFiles, PushFilesRequest, RerunSandboxRequest, ResolvedEngine,
        SandboxFileEntry, SessionStatus, StagedUploadFile, StartSandboxRequest, SystemCapabilities,
        TermInfo, VmReadiness,
    },
    monitor::{build_file_preview, export_packets_as_pcap, write_stored_zip},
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
}

impl Default for SandboxState {
    fn default() -> Self {
        Self {
            session: RwLock::new(None),
            packets: Arc::new(Mutex::new(Vec::new())),
            status: Mutex::new(SessionStatus::default()),
            wipe_notify: Arc::new(Notify::new()),
            wifi_bridge: Arc::new(Mutex::new(HostWifiBridgeController::default())),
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
pub async fn stop_and_wipe_sandbox(
    app: AppHandle,
    state: State<'_, SandboxState>,
) -> Result<SessionStatus, String> {
    state.wipe_notify.notify_waiters();
    state.wifi_bridge.lock().await.stop();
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
