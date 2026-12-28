use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    process::Command,
    sync::oneshot,
};

use crate::capabilities::detect_capabilities;

pub const DEFAULT_HW_BRIDGE_PORT: u16 = 8766;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostHardwareBridgeStatus {
    pub running: bool,
    pub port: u16,
    pub mps_available: bool,
    pub note: String,
}

impl Default for HostHardwareBridgeStatus {
    fn default() -> Self {
        Self {
            running: false,
            port: DEFAULT_HW_BRIDGE_PORT,
            mps_available: cfg!(target_os = "macos"),
            note: "Opt-in Host Hardware & Metal Bridge stopped".to_string(),
        }
    }
}

#[derive(Default)]
pub struct HostHardwareBridgeController {
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl HostHardwareBridgeController {
    pub fn status(&self) -> HostHardwareBridgeStatus {
        if self.shutdown_tx.is_some() {
            HostHardwareBridgeStatus {
                running: true,
                port: DEFAULT_HW_BRIDGE_PORT,
                mps_available: cfg!(target_os = "macos"),
                note: format!(
                    "Host Hardware & Metal Bridge active on 127.0.0.1:{}",
                    DEFAULT_HW_BRIDGE_PORT
                ),
            }
        } else {
            HostHardwareBridgeStatus::default()
        }
    }

    pub async fn start(&mut self) -> Result<HostHardwareBridgeStatus, String> {
        if self.shutdown_tx.is_some() {
            return Ok(self.status());
        }
        let listener = TcpListener::bind(("127.0.0.1", DEFAULT_HW_BRIDGE_PORT))
            .await
            .map_err(|e| {
                format!(
                    "Failed to bind Host Hardware Bridge on 127.0.0.1:{}: {e}",
                    DEFAULT_HW_BRIDGE_PORT
                )
            })?;
        let (tx, mut rx) = oneshot::channel::<()>();
        self.shutdown_tx = Some(tx);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    res = listener.accept() => {
                        match res {
                            Ok((stream, _)) => {
                                tokio::spawn(async move {
                                    handle_hw_client(stream).await;
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        Ok(self.status())
    }

    pub fn stop(&mut self) -> HostHardwareBridgeStatus {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        HostHardwareBridgeStatus::default()
    }
}

async fn handle_hw_client(mut stream: TcpStream) {
    let mut buf = [0u8; 4096];
    let n = match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return,
    };
    let req = String::from_utf8_lossy(&buf[..n]);
    let first_line = req.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/").split('?').next().unwrap_or("/");

    match (method, path) {
        ("GET", "/health") => {
            let caps = detect_capabilities();
            let body = json!({
                "ok": true,
                "os": caps.host_os,
                "arch": caps.host_arch,
                "cpuCores": caps.cpu_cores,
                "hostGpuName": caps.host_gpu_name,
                "metalSupported": cfg!(target_os = "macos"),
            })
            .to_string();
            let _ = write_json(&mut stream, 200, "OK", body.as_bytes()).await;
        }
        ("GET", "/devices") | ("GET", "/") => {
            let payload = collect_host_devices().await.to_string();
            let _ = write_json(&mut stream, 200, "OK", payload.as_bytes()).await;
        }
        _ => {
            let _ = write_json(&mut stream, 404, "Not Found", b"{\"ok\":false}").await;
        }
    }
}

async fn write_json(stream: &mut TcpStream, code: u16, reason: &str, body: &[u8]) -> std::io::Result<()> {
    let hdr = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(hdr.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

async fn collect_host_devices() -> Value {
    let caps = detect_capabilities();
    #[cfg(target_os = "macos")]
    let (audio, cameras) = {
        let mut audio_list = Vec::new();
        let mut cam_list = Vec::new();
        if let Ok(Ok(out)) = tokio::time::timeout(
            Duration::from_secs(6),
            Command::new("/usr/sbin/system_profiler")
                .args(["SPAudioDataType", "SPCameraDataType", "-json"])
                .output(),
        )
        .await
            && out.status.success()
            && let Ok(parsed) = serde_json::from_slice::<Value>(&out.stdout)
        {
            if let Some(arr) = parsed.get("SPAudioDataType").and_then(|v| v.as_array()) {
                for entry in arr {
                    if let Some(items) = entry.get("_items").and_then(|v| v.as_array()) {
                        for d in items {
                            if let Some(name) = d.get("_name").and_then(|v| v.as_str()) {
                                audio_list.push(name.to_string());
                            }
                        }
                    }
                }
            }
            if let Some(arr) = parsed.get("SPCameraDataType").and_then(|v| v.as_array()) {
                for c in arr {
                    if let Some(name) = c.get("_name").and_then(|v| v.as_str()) {
                        cam_list.push(name.to_string());
                    }
                }
            }
        }
        (audio_list, cam_list)
    };
    #[cfg(not(target_os = "macos"))]
    let (audio, cameras): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());

    json!({
        "ok": true,
        "os": caps.host_os,
        "arch": caps.host_arch,
        "cpuCores": caps.cpu_cores,
        "gpu": caps.host_gpu_name,
        "metalAccelerationHost": cfg!(target_os = "macos"),
        "audioDevices": audio,
        "cameraDevices": cameras,
    })
}

#[cfg(test)]
mod tests {
    use super::HostHardwareBridgeController;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn hw_bridge_reports_default_stopped() {
        let ctrl = HostHardwareBridgeController::default();
        assert!(!ctrl.status().running);
    }

    #[test]
    fn hw_bridge_health_roundtrip() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut ctrl = HostHardwareBridgeController::default();
            if let Ok(st) = ctrl.start().await {
                assert!(st.running);
                let mut s = tokio::net::TcpStream::connect(("127.0.0.1", st.port))
                    .await
                    .unwrap();
                s.write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
                let mut resp = String::new();
                s.read_to_string(&mut resp).await.unwrap();
                assert!(resp.contains("200 OK"));
                ctrl.stop();
            }
        });
    }
}
