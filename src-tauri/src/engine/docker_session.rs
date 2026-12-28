use std::{path::Path, process::Stdio, sync::Arc};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::Utc;
use serde_json::{Value, json};
use tauri::{AppHandle, Emitter};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    process::Command,
    sync::Mutex,
};

use super::{
    SandboxSession, StartRunOptions, agent_rpc_call, spawn_telemetry_listener,
};
use crate::{
    capabilities::{detect_capabilities, docker_enriched_path, find_docker_binary},
    models::{
        ConsoleLine, MemoryInspectResult, MemorySnapshot, NetworkPolicy, PacketEvent,
        ResolvedEngine, SandboxFileEntry,
    },
    vm_driver::free_loopback_port,
};

const GUEST_AGENT_PY: &str = include_str!("../../../vm-image/guest-agent/agent.py");

fn docker_cmd(bin: &Path) -> Command {
    let mut cmd = Command::new(bin);
    cmd.env("PATH", docker_enriched_path(bin));
    cmd
}

/// Runs the sandbox inside an ephemeral Docker container with RAM-only `/run/sandbox`
/// (`--tmpfs`), optional `--gpus all` (on Linux/Windows NVIDIA/ROCm hosts), and full
/// teardown of containers, volumes, networks, and labeled images on wipe.
pub struct DockerSandboxSession {
    container_id: Option<String>,
    agent_port: Option<u16>,
    vnc_ws_port: Option<u16>,
    staged_initial: Vec<(String, Vec<u8>)>,
    packets: Arc<Mutex<Vec<PacketEvent>>>,
}

impl DockerSandboxSession {
    pub fn new(packets: Arc<Mutex<Vec<PacketEvent>>>) -> Self {
        Self {
            container_id: None,
            agent_port: None,
            vnc_ws_port: None,
            staged_initial: Vec::new(),
            packets,
        }
    }

    async fn agent_rpc(&self, payload: Value) -> Result<Value, String> {
        let port = self
            .agent_port
            .ok_or_else(|| "Docker sandbox container is not running".to_string())?;
        agent_rpc_call(port, payload).await
    }
}

/// Erases all PySand Docker containers, volumes, networks, stacks, and labeled images.
/// Quickly skips if Docker CLI is absent or the Docker daemon is not responding within 1.5s.
pub async fn wipe_all_docker_artifacts() -> Result<String, String> {
    let Some(docker) = find_docker_binary() else {
        return Ok("Docker CLI not present; skipped Docker wipe.".to_string());
    };

    let ping = tokio::time::timeout(
        std::time::Duration::from_millis(1500),
        docker_cmd(&docker).args(["info", "--format", "{{.ServerVersion}}"]).output(),
    )
    .await;
    match ping {
        Ok(Ok(out)) if out.status.success() => {}
        _ => return Ok("Docker daemon not running; skipped Docker wipe.".to_string()),
    }

    let mut removed_containers = 0usize;
    let mut removed_volumes = 0usize;
    let mut removed_networks = 0usize;
    let mut removed_images = 0usize;

    // 1. Force-remove all containers labeled pysand.managed=1 (plus anonymous volumes with -v)
    if let Ok(out) = docker_cmd(&docker)
        .args(["ps", "-aq", "--filter", "label=pysand.managed=1"])
        .output()
        .await
    {
        let ids: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        if !ids.is_empty() {
            removed_containers = ids.len();
            let mut cmd = docker_cmd(&docker);
            cmd.args(["rm", "-f", "-v"]);
            cmd.args(&ids);
            let _ = cmd.output().await;
        }
    }

    // 2. Remove all volumes labeled pysand.managed=1
    if let Ok(out) = docker_cmd(&docker)
        .args(["volume", "ls", "-q", "--filter", "label=pysand.managed=1"])
        .output()
        .await
    {
        let vols: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        if !vols.is_empty() {
            removed_volumes = vols.len();
            let mut cmd = docker_cmd(&docker);
            cmd.args(["volume", "rm", "-f"]);
            cmd.args(&vols);
            let _ = cmd.output().await;
        }
    }

    // 3. Remove all networks / Compose stacks labeled pysand.managed=1
    if let Ok(out) = docker_cmd(&docker)
        .args(["network", "ls", "-q", "--filter", "label=pysand.managed=1"])
        .output()
        .await
    {
        let nets: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        if !nets.is_empty() {
            removed_networks = nets.len();
            let mut cmd = docker_cmd(&docker);
            cmd.args(["network", "rm"]);
            cmd.args(&nets);
            let _ = cmd.output().await;
        }
    }

    // 4. Remove any ephemeral sandbox images labeled pysand.managed=1
    if let Ok(out) = docker_cmd(&docker)
        .args(["images", "-q", "--filter", "label=pysand.managed=1"])
        .output()
        .await
    {
        let imgs: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        if !imgs.is_empty() {
            removed_images = imgs.len();
            let mut cmd = docker_cmd(&docker);
            cmd.args(["rmi", "-f"]);
            cmd.args(&imgs);
            let _ = cmd.output().await;
        }
    }

    Ok(format!(
        "Docker wipe complete: {removed_containers} containers, {removed_volumes} volumes, {removed_networks} networks, {removed_images} images erased."
    ))
}

#[async_trait]
impl SandboxSession for DockerSandboxSession {
    fn agent_port(&self) -> Option<u16> {
        self.agent_port
    }

    async fn push_files(&mut self, files: Vec<(String, Vec<u8>)>) -> Result<(), String> {
        if self.agent_port.is_none() {
            self.staged_initial.extend(files);
            return Ok(());
        }
        self.push_files_live(files).await
    }

    async fn push_files_live(&self, files: Vec<(String, Vec<u8>)>) -> Result<(), String> {
        let encoded: Vec<Value> = files
            .into_iter()
            .map(|(path, bytes)| {
                json!({
                    "path": path,
                    "b64": BASE64.encode(bytes),
                })
            })
            .collect();
        self.agent_rpc(json!({ "op": "push_files", "files": encoded }))
            .await?;
        Ok(())
    }

    async fn write_file(&self, sandbox_path: &str, bytes: Vec<u8>) -> Result<(), String> {
        self.agent_rpc(json!({
            "op": "write_file",
            "path": sandbox_path,
            "b64": BASE64.encode(bytes),
        }))
        .await?;
        Ok(())
    }

    async fn list_files(&self) -> Result<Vec<SandboxFileEntry>, String> {
        let resp = self.agent_rpc(json!({ "op": "list_files" })).await?;
        serde_json::from_value(resp["files"].clone()).map_err(|e| e.to_string())
    }

    async fn read_file(&self, sandbox_path: &str) -> Result<Vec<u8>, String> {
        let resp = self
            .agent_rpc(json!({ "op": "pull_file", "path": sandbox_path }))
            .await?;
        let b64 = resp["b64"]
            .as_str()
            .ok_or_else(|| "Docker agent omitted file payload".to_string())?;
        BASE64.decode(b64).map_err(|e| e.to_string())
    }

    async fn memory_snapshot(&self) -> Result<MemorySnapshot, String> {
        let resp = self.agent_rpc(json!({ "op": "memory_snapshot" })).await?;
        serde_json::from_value(resp["snapshot"].clone())
            .map_err(|e| format!("Invalid Docker memory snapshot: {e}"))
    }

    async fn inspect_memory_region(
        &self,
        pid: u32,
        address_range: &str,
        filter_query: &str,
    ) -> Result<MemoryInspectResult, String> {
        let resp = self
            .agent_rpc(json!({
                "op": "inspect_memory",
                "pid": pid,
                "addressRange": address_range,
                "filterQuery": filter_query,
            }))
            .await?;
        serde_json::from_value(resp["result"].clone()).map_err(|e| e.to_string())
    }

    async fn start_execution(
        &mut self,
        app: AppHandle,
        entrypoint: &str,
        net_policy: NetworkPolicy,
        ram_limit_mb: u32,
        enable_gpu: bool,
        options: StartRunOptions,
    ) -> Result<(Option<u16>, Option<u16>), String> {
        let docker = find_docker_binary()
            .ok_or_else(|| "Docker CLI not found. Install/start Docker or use Disposable Linux VM.".to_string())?;
        let caps = detect_capabilities();
        if !caps.docker_running {
            return Err("Docker daemon is not running. Start Docker Desktop / dockerd or switch to Disposable Linux VM.".to_string());
        }

        let agent_port = free_loopback_port()?;
        let vnc_ws_port = free_loopback_port()?;

        let use_gpu = enable_gpu && caps.docker_gpu_runtime;
        let use_host_net = net_policy == NetworkPolicy::HostNetwork;
        let container_name = format!("pysand-sandbox-{}", Utc::now().timestamp_millis());
        let tmpfs_spec = format!("/run/sandbox:rw,exec,nosuid,size={}m", ram_limit_mb);

        let mut args = vec![
            "run".to_string(),
            "-d".to_string(),
            "--rm".to_string(),
            "--init".to_string(),
            "--name".to_string(),
            container_name.clone(),
            "--label".to_string(),
            "pysand.managed=1".to_string(),
            "-e".to_string(),
            "PYSAND_ENGINE=docker".to_string(),
            "--memory".to_string(),
            format!("{ram_limit_mb}m"),
            "--tmpfs".to_string(),
            tmpfs_spec,
            "--cap-add".to_string(),
            "NET_RAW".to_string(),
            "--cap-add".to_string(),
            "NET_ADMIN".to_string(),
        ];

        // On Linux `--network host` shares loopback directly; on macOS/Windows Docker Desktop
        // bridge port-forwarding + host-gateway gives host/LAN access while keeping loopback ports working.
        if use_host_net && cfg!(target_os = "linux") {
            let vnc_rfb_port = free_loopback_port()?;
            args.extend([
                "--network".to_string(),
                "host".to_string(),
                "-e".to_string(),
                format!("PYSAND_AGENT_PORT={agent_port}"),
                "-e".to_string(),
                format!("PYSAND_VNC_PORT={vnc_rfb_port}"),
                "-e".to_string(),
                format!("PYSAND_VNC_WS_PORT={vnc_ws_port}"),
            ]);
        } else {
            args.extend([
                "-p".to_string(),
                format!("127.0.0.1:{agent_port}:7070"),
                "-p".to_string(),
                format!("127.0.0.1:{vnc_ws_port}:6080"),
                "--add-host".to_string(),
                "host.pysand.internal:host-gateway".to_string(),
            ]);
            if net_policy == NetworkPolicy::Offline {
                args.push("--network".to_string());
                args.push("none".to_string());
            }
        }
        if use_gpu {
            args.push("--gpus".to_string());
            args.push("all".to_string());
        }

        const BASE_IMAGE: &str = "python:3.12-slim";
        let has_image = docker_cmd(&docker)
            .args(["image", "inspect", BASE_IMAGE])
            .output()
            .await
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !has_image {
            if net_policy == NetworkPolicy::Offline {
                return Err(format!(
                    "Docker image '{BASE_IMAGE}' is not cached locally and Network Policy is Strict Offline. Run once with network enabled or run `docker pull {BASE_IMAGE}`."
                ));
            }
            let _ = app.emit(
                "sandbox://console",
                ConsoleLine {
                    timestamp: Utc::now().format("%H:%M:%S").to_string(),
                    stream: "system".to_string(),
                    text: format!("Pulling Docker base image {BASE_IMAGE} (first-time setup)..."),
                },
            );
            let mut pull_out = docker_cmd(&docker)
                .args(["pull", BASE_IMAGE])
                .output()
                .await
                .map_err(|e| format!("Failed to invoke docker pull: {e}"))?;
            if !pull_out.status.success() {
                let err_txt = String::from_utf8_lossy(&pull_out.stderr).to_string();
                if err_txt.contains("docker-credential-") || err_txt.contains("credentials") {
                    let anon_cfg = std::env::temp_dir().join(format!("pysand-docker-cfg-{}", Utc::now().timestamp_millis()));
                    let _ = std::fs::create_dir_all(&anon_cfg);
                    let _ = std::fs::write(anon_cfg.join("config.json"), b"{\"auths\":{}}");
                    pull_out = docker_cmd(&docker)
                        .env("DOCKER_CONFIG", &anon_cfg)
                        .args(["pull", BASE_IMAGE])
                        .output()
                        .await
                        .map_err(|e| format!("Failed to pull {BASE_IMAGE}: {e}"))?;
                    let _ = std::fs::remove_dir_all(&anon_cfg);
                }
                if !pull_out.status.success() {
                    return Err(format!(
                        "Docker pull failed for '{BASE_IMAGE}': {}",
                        String::from_utf8_lossy(&pull_out.stderr)
                    ));
                }
            }
        }

        args.push(BASE_IMAGE.to_string());
        args.push("sleep".to_string());
        args.push("infinity".to_string());

        let _ = app.emit(
            "sandbox://console",
            ConsoleLine {
                timestamp: Utc::now().format("%H:%M:%S").to_string(),
                stream: "system".to_string(),
                text: format!(
                    "Starting ephemeral Docker container (RAM tmpfs {ram_limit_mb} MB, GPU={}, policy={net_policy:?})...",
                    if use_gpu { "attached" } else { "CPU-only" }
                ),
            },
        );

        let out = docker_cmd(&docker)
            .args(&args)
            .output()
            .await
            .map_err(|e| format!("Failed to start Docker container: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "Docker run failed: {}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        let cid = String::from_utf8_lossy(&out.stdout).trim().to_string();
        self.container_id = Some(cid.clone());
        self.agent_port = Some(agent_port);
        self.vnc_ws_port = Some(vnc_ws_port);

        // Stream agent.py directly into container memory/tmpfs without mounting any host files.
        let mut exec_child = docker_cmd(&docker)
            .args([
                "exec",
                "-i",
                &cid,
                "sh",
                "-c",
                "mkdir -p /opt/pysand-agent /run/sandbox && cat > /opt/pysand-agent/agent.py",
            ])
            .stdin(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed to inject guest agent into Docker container: {e}"))?;
        if let Some(mut stdin) = exec_child.stdin.take() {
            let _ = stdin.write_all(GUEST_AGENT_PY.as_bytes()).await;
        }
        let upload_status = exec_child
            .wait()
            .await
            .map_err(|e| format!("Failed waiting for agent upload into Docker container: {e}"))?;
        if !upload_status.success() {
            return Err("Failed writing guest agent into Docker container.".to_string());
        }

        let launch_status = docker_cmd(&docker)
            .args([
                "exec",
                "-d",
                &cid,
                "sh",
                "-c",
                "python3 /opt/pysand-agent/agent.py >/tmp/agent.log 2>&1",
            ])
            .status()
            .await
            .map_err(|e| format!("Failed to launch guest agent inside Docker container: {e}"))?;
        if !launch_status.success() {
            return Err("Failed launching guest agent daemon inside Docker container.".to_string());
        }

        let mut connected = false;
        for _ in 0..40 {
            if let Ok(mut probe) = TcpStream::connect(("127.0.0.1", agent_port)).await {
                if probe.write_all(b"{\"op\":\"list_files\"}\n").await.is_ok() {
                    let mut r = BufReader::new(probe);
                    let mut line = String::new();
                    if r.read_line(&mut line).await.is_ok() && line.contains("\"ok\"") {
                        connected = true;
                        break;
                    }
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        if !connected {
            return Err("Timed out waiting for agent inside Docker container.".to_string());
        }

        spawn_telemetry_listener(
            app.clone(),
            agent_port,
            ResolvedEngine::Docker,
            net_policy,
            use_gpu,
            vnc_ws_port,
            Arc::clone(&self.packets),
        )
        .await;

        let initial = std::mem::take(&mut self.staged_initial);
        if !initial.is_empty() {
            self.push_files(initial).await?;
        }

        if options.use_bundled_venv
            && let Some(ref cap_path) = options.pysexe_capsule_path
        {
            super::agent_import_venv_from_capsule(agent_port, std::path::Path::new(cap_path)).await?;
        }

        let start_resp = self
            .agent_rpc(options.to_agent_fields(entrypoint, net_policy, "run"))
            .await?;

        let vnc_port = if start_resp["hasDesktopUi"].as_bool().unwrap_or(false) {
            Some(vnc_ws_port)
        } else {
            None
        };

        Ok((None, vnc_port))
    }

    async fn rerun_execution(
        &self,
        entrypoint: &str,
        net_policy: NetworkPolicy,
        options: StartRunOptions,
    ) -> Result<(Option<u16>, Option<u16>), String> {
        let vnc_ws_port = self.vnc_ws_port.unwrap_or(0);
        let resp = self
            .agent_rpc(options.to_agent_fields(entrypoint, net_policy, "rerun"))
            .await?;
        let vnc_port = if resp["hasDesktopUi"].as_bool().unwrap_or(false) && vnc_ws_port > 0 {
            Some(vnc_ws_port)
        } else {
            None
        };
        Ok((None, vnc_port))
    }

    async fn pause_execution(&self) -> Result<(), String> {
        self.agent_rpc(json!({ "op": "pause" })).await?;
        Ok(())
    }

    async fn resume_execution(&self) -> Result<(), String> {
        self.agent_rpc(json!({ "op": "resume" })).await?;
        Ok(())
    }

    async fn send_stdin(&self, input: &str) -> Result<(), String> {
        self.agent_rpc(json!({ "op": "stdin", "input": input })).await?;
        Ok(())
    }

    async fn run_shell_command(&self, command: &str) -> Result<(), String> {
        self.agent_rpc(json!({ "op": "shell", "command": command }))
            .await?;
        Ok(())
    }

    async fn wipe_and_stop(&mut self) -> Result<(), String> {
        self.staged_initial.clear();
        self.container_id = None;
        self.agent_port = None;
        self.vnc_ws_port = None;
        let _ = wipe_all_docker_artifacts().await?;
        Ok(())
    }
}
