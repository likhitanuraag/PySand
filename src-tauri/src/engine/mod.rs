use std::{collections::BTreeMap, sync::Arc};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::Utc;
use serde_json::{Value, json};
use tauri::{AppHandle, Emitter};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    sync::Mutex,
};

use crate::{
    models::{
        CapturedWindowEndpoint, ConsoleLine, FsEvent, GuiWindowInfo, HttpTrafficEvent,
        MemoryInspectResult, MemoryScanMatch, MemorySnapshot, NetworkPolicy, PacketEvent,
        PipPackageInfo, ResolvedEngine, SandboxFileEntry, SandboxSnapshotInfo, SessionStatus,
        SinkholeRule, TermInfo, TermOutputEvent,
    },
    vm_driver::spawn_agent_port_tunnel,
};

pub mod docker_session;
pub mod vm_session;

#[derive(Debug, Clone, Default)]
pub struct StartRunOptions {
    pub allowed_domains: Vec<String>,
    pub python_version: String,
    pub system_packages: Vec<String>,
    pub cli_args: String,
    pub env_vars: Vec<(String, String)>,
    pub max_runtime_sec: u32,
    pub enable_https_decrypt: bool,
    pub enable_honeypot: bool,
    pub sinkhole_rules: Vec<SinkholeRule>,
    pub extra_pip_packages: Vec<String>,
    pub pysexe_capsule_path: Option<String>,
    pub use_bundled_venv: bool,
}

impl StartRunOptions {
    pub fn to_agent_fields(&self, entrypoint: &str, net_policy: NetworkPolicy, op: &str) -> Value {
        let args: Vec<&str> = self.cli_args.split_whitespace().collect();
        let env_map: BTreeMap<String, String> = self
            .env_vars
            .iter()
            .filter(|(k, _)| !k.trim().is_empty())
            .map(|(k, v)| (k.trim().to_string(), v.clone()))
            .collect();
        let max_sec = (self.max_runtime_sec > 0).then_some(self.max_runtime_sec);
        json!({
            "op": op,
            "entrypoint": entrypoint,
            "networkPolicy": net_policy,
            "allowedDomains": self.allowed_domains,
            "pythonVersion": self.python_version,
            "systemPackages": self.system_packages,
            "cliArgs": args,
            "envVars": env_map,
            "maxRuntimeSec": max_sec,
            "enableHttpsDecrypt": self.enable_https_decrypt,
            "enableHoneypot": self.enable_honeypot,
            "sinkholeRules": self.sinkhole_rules,
            "extraPipPackages": self.extra_pip_packages,
        })
    }
}

#[async_trait]
pub trait SandboxSession: Send + Sync {
    fn agent_port(&self) -> Option<u16>;

    async fn push_files(&mut self, files: Vec<(String, Vec<u8>)>) -> Result<(), String>;

    async fn push_files_live(&self, files: Vec<(String, Vec<u8>)>) -> Result<(), String>;

    async fn write_file(&self, sandbox_path: &str, bytes: Vec<u8>) -> Result<(), String>;

    async fn list_files(&self) -> Result<Vec<SandboxFileEntry>, String>;

    async fn read_file(&self, sandbox_path: &str) -> Result<Vec<u8>, String>;

    async fn memory_snapshot(&self) -> Result<MemorySnapshot, String>;

    async fn inspect_memory_region(
        &self,
        pid: u32,
        address_range: &str,
        filter_query: &str,
    ) -> Result<MemoryInspectResult, String>;

    async fn start_execution(
        &mut self,
        app: AppHandle,
        entrypoint: &str,
        net_policy: NetworkPolicy,
        ram_limit_mb: u32,
        enable_gpu: bool,
        options: StartRunOptions,
    ) -> Result<(Option<u16>, Option<u16>), String>;

    async fn rerun_execution(
        &self,
        entrypoint: &str,
        net_policy: NetworkPolicy,
        options: StartRunOptions,
    ) -> Result<(Option<u16>, Option<u16>), String>;

    async fn pause_execution(&self) -> Result<(), String>;

    async fn resume_execution(&self) -> Result<(), String>;

    async fn send_stdin(&self, input: &str) -> Result<(), String>;

    async fn run_shell_command(&self, command: &str) -> Result<(), String>;

    async fn open_terminal(&self, title: Option<&str>) -> Result<TermInfo, String> {
        let port = self
            .agent_port()
            .ok_or_else(|| "Sandbox is not running".to_string())?;
        let resp = agent_rpc_call(port, json!({ "op": "term_open", "title": title })).await?;
        Ok(TermInfo {
            term_id: resp["termId"].as_str().unwrap_or("term-1").to_string(),
            title: resp["title"].as_str().unwrap_or("Terminal").to_string(),
        })
    }

    async fn send_terminal_input(&self, term_id: &str, data: &str) -> Result<(), String> {
        let port = self
            .agent_port()
            .ok_or_else(|| "Sandbox is not running".to_string())?;
        agent_rpc_call(port, json!({ "op": "term_input", "termId": term_id, "data": data })).await?;
        Ok(())
    }

    async fn close_terminal(&self, term_id: &str) -> Result<(), String> {
        let port = self
            .agent_port()
            .ok_or_else(|| "Sandbox is not running".to_string())?;
        agent_rpc_call(port, json!({ "op": "term_close", "termId": term_id })).await?;
        Ok(())
    }

    async fn resize_terminal(&self, term_id: &str, rows: u16, cols: u16) -> Result<(), String> {
        let port = self
            .agent_port()
            .ok_or_else(|| "Sandbox is not running".to_string())?;
        agent_rpc_call(
            port,
            json!({ "op": "term_resize", "termId": term_id, "rows": rows, "cols": cols }),
        )
        .await?;
        Ok(())
    }

    async fn create_folder(&self, sandbox_path: &str) -> Result<(), String> {
        let port = self
            .agent_port()
            .ok_or_else(|| "Sandbox is not running".to_string())?;
        agent_rpc_call(port, json!({ "op": "mkdir", "path": sandbox_path })).await?;
        Ok(())
    }

    async fn delete_path(&self, sandbox_path: &str) -> Result<(), String> {
        let port = self
            .agent_port()
            .ok_or_else(|| "Sandbox is not running".to_string())?;
        agent_rpc_call(port, json!({ "op": "delete_path", "path": sandbox_path })).await?;
        Ok(())
    }

    async fn rename_path(&self, old_path: &str, new_path: &str) -> Result<(), String> {
        let port = self
            .agent_port()
            .ok_or_else(|| "Sandbox is not running".to_string())?;
        agent_rpc_call(
            port,
            json!({ "op": "rename_path", "oldPath": old_path, "newPath": new_path }),
        )
        .await?;
        Ok(())
    }

    async fn set_network_policy(
        &self,
        net_policy: NetworkPolicy,
        allowed_domains: Vec<String>,
    ) -> Result<(), String> {
        let port = self
            .agent_port()
            .ok_or_else(|| "Sandbox is not running".to_string())?;
        agent_rpc_call(
            port,
            json!({
                "op": "set_network_policy",
                "networkPolicy": net_policy,
                "allowedDomains": allowed_domains,
            }),
        )
        .await?;
        Ok(())
    }

    async fn scan_memory(&self, pid: u32, query: &str) -> Result<Vec<MemoryScanMatch>, String> {
        let port = self
            .agent_port()
            .ok_or_else(|| "Sandbox is not running".to_string())?;
        let resp = agent_rpc_call(
            port,
            json!({ "op": "scan_memory", "pid": pid, "query": query }),
        )
        .await?;
        serde_json::from_value(resp["matches"].clone()).map_err(|e| e.to_string())
    }

    async fn capture_gui_window(&self, win_id: &str) -> Result<CapturedWindowEndpoint, String> {
        let port = self
            .agent_port()
            .ok_or_else(|| "Sandbox is not running".to_string())?;
        let resp = agent_rpc_call(port, json!({ "op": "capture_window", "winId": win_id })).await?;
        let guest_ws_port = resp["wsGuestPort"]
            .as_u64()
            .ok_or_else(|| "Guest agent omitted window VNC port".to_string())?
            as u16;
        let local_ws_port = spawn_agent_port_tunnel(port, guest_ws_port).await?;
        Ok(CapturedWindowEndpoint {
            win_id: win_id.to_string(),
            vnc_ws_port: local_ws_port,
        })
    }

    async fn focus_gui_window(&self, win_id: &str) -> Result<(), String> {
        let port = self
            .agent_port()
            .ok_or_else(|| "Sandbox is not running".to_string())?;
        agent_rpc_call(port, json!({ "op": "focus_window", "winId": win_id })).await?;
        Ok(())
    }

    async fn snapshot_list(&self) -> Result<Vec<SandboxSnapshotInfo>, String> {
        let port = self
            .agent_port()
            .ok_or_else(|| "Sandbox is not running".to_string())?;
        let resp = agent_rpc_call(port, json!({ "op": "snapshot_list" })).await?;
        serde_json::from_value(resp["snapshots"].clone()).map_err(|e| e.to_string())
    }

    async fn snapshot_create(&self, label: Option<&str>) -> Result<Vec<SandboxSnapshotInfo>, String> {
        let port = self
            .agent_port()
            .ok_or_else(|| "Sandbox is not running".to_string())?;
        let resp = agent_rpc_call(port, json!({ "op": "snapshot_create", "label": label })).await?;
        serde_json::from_value(resp["snapshots"].clone()).map_err(|e| e.to_string())
    }

    async fn snapshot_restore(&self, snapshot_id: &str) -> Result<(), String> {
        let port = self
            .agent_port()
            .ok_or_else(|| "Sandbox is not running".to_string())?;
        agent_rpc_call(port, json!({ "op": "snapshot_restore", "snapshotId": snapshot_id })).await?;
        Ok(())
    }

    async fn pip_list(&self) -> Result<Vec<PipPackageInfo>, String> {
        let port = self
            .agent_port()
            .ok_or_else(|| "Sandbox is not running".to_string())?;
        let resp = agent_rpc_call(port, json!({ "op": "pip_list" })).await?;
        serde_json::from_value(resp["packages"].clone()).map_err(|e| e.to_string())
    }

    async fn pip_install(&self, packages: Vec<String>) -> Result<(), String> {
        let port = self
            .agent_port()
            .ok_or_else(|| "Sandbox is not running".to_string())?;
        agent_rpc_call(port, json!({ "op": "pip_install", "packages": packages })).await?;
        Ok(())
    }

    async fn wipe_and_stop(&mut self) -> Result<(), String>;
}

pub async fn agent_rpc_call(agent_port: u16, payload: Value) -> Result<Value, String> {
    let io_future = async move {
        let mut stream = TcpStream::connect(("127.0.0.1", agent_port))
            .await
            .map_err(|e| format!("Failed to reach sandbox guest agent: {e}"))?;
        let line = serde_json::to_string(&payload).map_err(|e| e.to_string())?;
        stream
            .write_all(format!("{line}\n").as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let mut reader = BufReader::new(stream);
        let mut resp_line = String::new();
        reader
            .read_line(&mut resp_line)
            .await
            .map_err(|e| format!("Guest agent read error: {e}"))?;
        let resp: Value = serde_json::from_str(&resp_line)
            .map_err(|e| format!("Invalid guest agent JSON: {e}"))?;
        if resp["ok"].as_bool() == Some(false) {
            return Err(resp["error"]
                .as_str()
                .unwrap_or("Sandbox guest agent error")
                .to_string());
        }
        Ok(resp)
    };
    tokio::time::timeout(std::time::Duration::from_secs(6), io_future)
        .await
        .map_err(|_| "Timed out waiting for sandbox guest agent reply".to_string())?
}

pub async fn agent_export_venv_to_file(
    agent_port: u16,
    dest_path: &std::path::Path,
) -> Result<u64, String> {
    use tokio::io::AsyncReadExt;

    let mut stream = TcpStream::connect(("127.0.0.1", agent_port))
        .await
        .map_err(|e| format!("Failed to reach sandbox guest agent: {e}"))?;
    stream
        .write_all(b"{\"op\":\"export_venv_stream\"}\n")
        .await
        .map_err(|e| e.to_string())?;

    let mut reader = BufReader::new(stream);
    let mut header_line = String::new();
    reader
        .read_line(&mut header_line)
        .await
        .map_err(|e| format!("Failed reading venv export header: {e}"))?;
    let hdr: Value = serde_json::from_str(&header_line)
        .map_err(|e| format!("Invalid venv export response: {e}"))?;
    if hdr["ok"].as_bool() != Some(true) {
        return Err(hdr["error"]
            .as_str()
            .unwrap_or("No sandbox .venv available to export")
            .to_string());
    }
    let expected_size = hdr["size"].as_u64().unwrap_or(0);
    let mut file = tokio::fs::File::create(dest_path)
        .await
        .map_err(|e| format!("Failed creating temp venv archive: {e}"))?;
    let mut total = 0u64;
    let mut buf = vec![0u8; 65536];
    while total < expected_size {
        let to_read = ((expected_size - total) as usize).min(buf.len());
        let n = reader
            .read(&mut buf[..to_read])
            .await
            .map_err(|e| format!("Error streaming .venv bytes: {e}"))?;
        if n == 0 {
            return Err("Unexpected EOF while streaming .venv from sandbox".to_string());
        }
        file.write_all(&buf[..n])
            .await
            .map_err(|e| format!("Error writing temp venv archive: {e}"))?;
        total += n as u64;
    }
    Ok(total)
}

pub async fn agent_import_venv_from_capsule(
    agent_port: u16,
    capsule_path: &std::path::Path,
) -> Result<(), String> {
    use tokio::io::AsyncReadExt;

    let Some(tmp_tar) = crate::pysexe::extract_bundled_venv_to_temp(capsule_path)? else {
        return Ok(());
    };
    let size = std::fs::metadata(&tmp_tar)
        .map_err(|e| format!("Failed reading extracted venv metadata: {e}"))?
        .len();

    let res = async {
        let stream = TcpStream::connect(("127.0.0.1", agent_port))
            .await
            .map_err(|e| format!("Failed reaching guest agent for .venv restore: {e}"))?;
        let (read_half, mut write_half) = stream.into_split();
        let req = json!({ "op": "import_venv_stream", "size": size }).to_string();
        write_half
            .write_all(format!("{req}\n").as_bytes())
            .await
            .map_err(|e| e.to_string())?;

        let mut reader = BufReader::new(read_half);
        let mut ack = String::new();
        reader
            .read_line(&mut ack)
            .await
            .map_err(|e| format!("Guest agent failed .venv import handshake: {e}"))?;
        let ack_json: Value = serde_json::from_str(&ack).unwrap_or(Value::Null);
        if ack_json["ok"].as_bool() != Some(true) {
            return Err("Guest agent declined .venv stream".to_string());
        }

        let mut src = tokio::fs::File::open(&tmp_tar)
            .await
            .map_err(|e| format!("Failed opening temp venv archive: {e}"))?;
        let mut buf = vec![0u8; 65536];
        loop {
            let n = src.read(&mut buf).await.map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            write_half.write_all(&buf[..n]).await.map_err(|e| e.to_string())?;
        }
        write_half.flush().await.map_err(|e| e.to_string())?;

        let mut done_line = String::new();
        reader
            .read_line(&mut done_line)
            .await
            .map_err(|e| format!("Guest agent timed out extracting bundled .venv: {e}"))?;
        let done_json: Value = serde_json::from_str(&done_line).unwrap_or(Value::Null);
        if done_json["ok"].as_bool() != Some(true) {
            return Err(done_json["error"]
                .as_str()
                .unwrap_or("Failed extracting bundled .venv inside sandbox")
                .to_string());
        }
        Ok(())
    }
    .await;

    let _ = std::fs::remove_file(&tmp_tar);
    res
}

pub fn emit_session_phase(
    app: &AppHandle,
    engine: ResolvedEngine,
    phase: &str,
    detail: impl Into<String>,
    net_policy: NetworkPolicy,
    gpu_active: bool,
    vnc_ws_port: Option<u16>,
    web_ui_ports: Vec<u16>,
    exit_code: Option<i32>,
) {
    let paused = phase == "paused";
    let running = !matches!(phase, "idle" | "completed" | "failed");
    let web_ui_port = web_ui_ports.first().copied();
    let _ = app.emit(
        "sandbox://status",
        SessionStatus {
            running,
            paused,
            phase: phase.to_string(),
            phase_detail: detail.into(),
            exit_code,
            engine: Some(engine),
            network_policy: net_policy,
            network_currently_active: net_policy != NetworkPolicy::Offline,
            gpu_active,
            web_ui_port,
            web_ui_ports,
            vnc_ws_port,
        },
    );
}

/// Subscribes to the guest agent JSON-lines telemetry stream and relays all events to the frontend.
pub async fn spawn_telemetry_listener(
    app: AppHandle,
    agent_port: u16,
    engine: ResolvedEngine,
    net_policy: NetworkPolicy,
    gpu_active: bool,
    vnc_ws_port: u16,
    packets: Arc<Mutex<Vec<PacketEvent>>>,
) {
    let (sub_tx, sub_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let Ok(mut stream) = TcpStream::connect(("127.0.0.1", agent_port)).await else {
            let _ = sub_tx.send(());
            return;
        };
        let _ = stream.write_all(b"{\"op\":\"stream_events\"}\n").await;
        let _ = sub_tx.send(());

        let mut web_ui_ports: Vec<u16> = Vec::new();
        let mut lines = BufReader::new(stream).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let Ok(evt) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            match evt["kind"].as_str() {
                Some("console") => {
                    if let Ok(c) = serde_json::from_value::<ConsoleLine>(evt["data"].clone()) {
                        let _ = app.emit("sandbox://console", c);
                    }
                }
                Some("term_output") => {
                    if let Ok(t) = serde_json::from_value::<TermOutputEvent>(evt["data"].clone()) {
                        let _ = app.emit("sandbox://term_output", t);
                    }
                }
                Some("gui_windows") => {
                    if let Ok(wins) =
                        serde_json::from_value::<Vec<GuiWindowInfo>>(evt["data"]["windows"].clone())
                    {
                        let _ = app.emit("sandbox://gui_windows", wins);
                    }
                }
                Some("status") => {
                    let phase = evt["data"]["phase"].as_str().unwrap_or("running");
                    let detail = evt["data"]["detail"].as_str().unwrap_or("");
                    let exit_code = evt["data"]["exitCode"].as_i64().map(|n| n as i32);
                    emit_session_phase(
                        &app,
                        engine,
                        phase,
                        detail,
                        net_policy,
                        gpu_active,
                        Some(vnc_ws_port),
                        web_ui_ports.clone(),
                        exit_code,
                    );
                }
                Some("web_port") => {
                    if let Some(guest_p) = evt["data"]["port"].as_u64() {
                        if let Ok(local_p) = spawn_agent_port_tunnel(agent_port, guest_p as u16).await
                        {
                            if !web_ui_ports.contains(&local_p) {
                                web_ui_ports.push(local_p);
                            }
                            emit_session_phase(
                                &app,
                                engine,
                                "running",
                                format!("Web UI active on 127.0.0.1:{local_p}"),
                                net_policy,
                                gpu_active,
                                Some(vnc_ws_port),
                                web_ui_ports.clone(),
                                None,
                            );
                        }
                    }
                }
                Some("packet") => {
                    if let Ok(mut p) = serde_json::from_value::<PacketEvent>(evt["data"].clone()) {
                        if let Some(raw_b64) = evt["rawB64"].as_str() {
                            p.raw_frame = BASE64.decode(raw_b64).unwrap_or_default();
                        }
                        packets.lock().await.push(p.clone());
                        let _ = app.emit("sandbox://packet", p);
                    }
                }
                Some("http") => {
                    if let Ok(h) = serde_json::from_value::<HttpTrafficEvent>(evt["data"].clone()) {
                        let _ = app.emit("sandbox://http", h);
                    }
                }
                Some("memory") => {
                    if let Ok(m) = serde_json::from_value::<MemorySnapshot>(evt["data"].clone()) {
                        let _ = app.emit("sandbox://memory", m);
                    }
                }
                Some("fs") => {
                    if let Ok(f) = serde_json::from_value::<FsEvent>(evt["data"].clone()) {
                        let _ = app.emit("sandbox://fs", f);
                    }
                }
                _ => {}
            }
        }
        let _ = app.emit(
            "sandbox://console",
            ConsoleLine {
                timestamp: Utc::now().format("%H:%M:%S").to_string(),
                stream: "system".to_string(),
                text: "Sandbox telemetry stream closed.".to_string(),
            },
        );
    });
    let _ = sub_rx.await;
}
