use std::sync::Arc;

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

use super::{
    SandboxSession, StartRunOptions, agent_rpc_call, emit_session_phase, spawn_telemetry_listener,
};
use crate::{
    models::{
        ConsoleLine, MemoryInspectResult, MemorySnapshot, NetworkPolicy, PacketEvent,
        ResolvedEngine, SandboxFileEntry,
    },
    vm_driver::{SandboxVmDriver, VmEndpoints, create_platform_driver},
};

/// Drives an isolated disposable Linux VM via its in-RAM `guest-agent` JSON-lines protocol.
pub struct VmSandboxSession {
    driver: Box<dyn SandboxVmDriver>,
    endpoints: Option<VmEndpoints>,
    staged_initial: Vec<(String, Vec<u8>)>,
    packets: Arc<Mutex<Vec<PacketEvent>>>,
    latest_memory: Arc<Mutex<Option<MemorySnapshot>>>,
}

impl VmSandboxSession {
    pub fn new(packets: Arc<Mutex<Vec<PacketEvent>>>) -> Self {
        Self {
            driver: create_platform_driver(),
            endpoints: None,
            staged_initial: Vec::new(),
            packets,
            latest_memory: Arc::new(Mutex::new(None)),
        }
    }

    async fn agent_rpc(&self, payload: Value) -> Result<Value, String> {
        let ep = self
            .endpoints
            .as_ref()
            .ok_or_else(|| "VM is not running".to_string())?;
        agent_rpc_call(ep.agent_port, payload).await
    }
}

#[async_trait]
impl SandboxSession for VmSandboxSession {
    fn agent_port(&self) -> Option<u16> {
        self.endpoints.as_ref().map(|e| e.agent_port)
    }

    async fn push_files(&mut self, files: Vec<(String, Vec<u8>)>) -> Result<(), String> {
        if self.endpoints.is_none() {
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
            .ok_or_else(|| "Guest agent omitted file payload".to_string())?;
        BASE64.decode(b64).map_err(|e| e.to_string())
    }

    async fn memory_snapshot(&self) -> Result<MemorySnapshot, String> {
        let resp = self.agent_rpc(json!({ "op": "memory_snapshot" })).await?;
        let snap: MemorySnapshot = serde_json::from_value(resp["snapshot"].clone())
            .map_err(|e| format!("Invalid memory snapshot: {e}"))?;
        *self.latest_memory.lock().await = Some(snap.clone());
        Ok(snap)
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
        _enable_gpu: bool,
        options: StartRunOptions,
    ) -> Result<(Option<u16>, Option<u16>), String> {
        emit_session_phase(
            &app,
            ResolvedEngine::EphemeralVm,
            "booting_vm",
            "Booting disposable Linux VM (QEMU -snapshot)...",
            net_policy,
            false,
            None,
            vec![],
            None,
        );
        let endpoints = self.driver.boot_ephemeral(net_policy, ram_limit_mb).await?;
        self.endpoints = Some(endpoints.clone());

        let _ = app.emit(
            "sandbox://console",
            ConsoleLine {
                timestamp: Utc::now().format("%H:%M:%S").to_string(),
                stream: "system".to_string(),
                text: "Booting disposable Linux VM (QEMU -snapshot, zero host writes)...".to_string(),
            },
        );

        let mut connected = false;
        for attempt in 0..120 {
            if attempt > 0 && attempt % 4 == 0 {
                emit_session_phase(
                    &app,
                    ResolvedEngine::EphemeralVm,
                    "booting_vm",
                    format!("Booting Linux VM ({}s)...", attempt / 2),
                    net_policy,
                    false,
                    None,
                    vec![],
                    None,
                );
            }
            if let Ok(mut probe) = TcpStream::connect(("127.0.0.1", endpoints.agent_port)).await {
                if probe.write_all(b"{\"op\":\"list_files\"}\n").await.is_ok() {
                    let mut r = BufReader::new(probe);
                    let mut line = String::new();
                    if r.read_line(&mut line).await.is_ok() && line.contains("\"ok\"") {
                        connected = true;
                        break;
                    }
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        if !connected {
            emit_session_phase(
                &app,
                ResolvedEngine::EphemeralVm,
                "failed",
                "Timed out waiting for VM guest agent",
                net_policy,
                false,
                None,
                vec![],
                Some(1),
            );
            return Err("Timed out waiting for VM guest agent to come online.".to_string());
        }

        spawn_telemetry_listener(
            app.clone(),
            endpoints.agent_port,
            ResolvedEngine::EphemeralVm,
            net_policy,
            false,
            endpoints.vnc_ws_port,
            Arc::clone(&self.packets),
        )
        .await;

        let initial = std::mem::take(&mut self.staged_initial);
        if !initial.is_empty() {
            emit_session_phase(
                &app,
                ResolvedEngine::EphemeralVm,
                "pushing_files",
                format!("Streaming {} files into VM RAM...", initial.len()),
                net_policy,
                false,
                None,
                vec![],
                None,
            );
            self.push_files(initial).await?;
        }

        if options.use_bundled_venv
            && let Some(ref cap_path) = options.pysexe_capsule_path
        {
            emit_session_phase(
                &app,
                ResolvedEngine::EphemeralVm,
                "installing_deps",
                "Restoring bundled .venv from .pysexe capsule into VM...",
                net_policy,
                false,
                None,
                vec![],
                None,
            );
            super::agent_import_venv_from_capsule(endpoints.agent_port, std::path::Path::new(cap_path)).await?;
        }

        let start_resp = self
            .agent_rpc(options.to_agent_fields(entrypoint, net_policy, "run"))
            .await?;

        let vnc_port = if start_resp["hasDesktopUi"].as_bool().unwrap_or(false) {
            Some(endpoints.vnc_ws_port)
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
        let ep = self
            .endpoints
            .as_ref()
            .ok_or_else(|| "VM is not running".to_string())?
            .clone();
        let resp = self
            .agent_rpc(options.to_agent_fields(entrypoint, net_policy, "rerun"))
            .await?;
        let vnc_port = if resp["hasDesktopUi"].as_bool().unwrap_or(false) {
            Some(ep.vnc_ws_port)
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
        self.endpoints = None;
        self.driver.wipe_and_destroy().await
    }
}
