use std::net::TcpListener as StdTcpListener;

use async_trait::async_trait;
use serde_json::json;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};

use crate::models::NetworkPolicy;

pub mod bootstrap;
#[cfg(target_os = "linux")]
pub mod linux_kvm;
#[cfg(target_os = "macos")]
pub mod macos_vf;
#[cfg(target_os = "windows")]
pub mod windows_qemu;

#[derive(Debug, Clone)]
pub struct VmEndpoints {
    /// Local host loopback port forwarding to the VM guest-agent control channel (:7070).
    pub agent_port: u16,
    /// Local host loopback port forwarding to the VM's websockify/noVNC display stream (:6080).
    pub vnc_ws_port: u16,
}

#[async_trait]
pub trait SandboxVmDriver: Send + Sync {
    async fn boot_ephemeral(&mut self, net_policy: NetworkPolicy, ram_mb: u32) -> Result<VmEndpoints, String>;
    #[expect(dead_code, reason = "Used when toggling NIC lockdown mid-session")]
    async fn set_network_enabled(&mut self, enabled: bool) -> Result<(), String>;
    #[expect(dead_code, reason = "Trait wrapper for spawn_agent_port_tunnel")]
    async fn open_guest_port_tunnel(&self, guest_port: u16) -> Result<u16, String>;
    async fn wipe_and_destroy(&mut self) -> Result<(), String>;
}

pub fn free_loopback_port() -> Result<u16, String> {
    let listener = StdTcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    Ok(listener.local_addr().map_err(|e| e.to_string())?.port())
}

/// Binds a local host loopback port and relays every connection through the VM guest agent's
/// `{"op":"tunnel","port":guest_port}` stream so unmodified `127.0.0.1:PORT` web UIs work
/// across macOS, Windows, and Linux without exposing the VM to the LAN.
pub async fn spawn_agent_port_tunnel(agent_port: u16, guest_port: u16) -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("Failed to bind tunnel port: {e}"))?;
    let local_port = listener.local_addr().map_err(|e| e.to_string())?.port();

    tokio::spawn(async move {
        while let Ok((mut client_stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(upstream) = TcpStream::connect(("127.0.0.1", agent_port)).await else {
                    return;
                };
                let (read_half, mut write_half) = upstream.into_split();
                let req = json!({ "op": "tunnel", "port": guest_port }).to_string();
                if write_half.write_all(format!("{req}\n").as_bytes()).await.is_err() {
                    return;
                }
                let mut reader = BufReader::new(read_half);
                let mut ack = String::new();
                if reader.read_line(&mut ack).await.is_err() || !ack.contains("\"ok\":true") {
                    return;
                }
                let mut upstream_stream = reader.into_inner().reunite(write_half).ok();
                if let Some(ref mut remote) = upstream_stream {
                    let _ = tokio::io::copy_bidirectional(&mut client_stream, remote).await;
                }
            });
        }
    });

    Ok(local_port)
}

pub fn create_platform_driver() -> Box<dyn SandboxVmDriver> {
    #[cfg(target_os = "macos")]
    {
        Box::new(macos_vf::MacOsVfDriver::default())
    }
    #[cfg(target_os = "windows")]
    {
        Box::new(windows_qemu::WindowsQemuDriver::default())
    }
    #[cfg(target_os = "linux")]
    {
        Box::new(linux_kvm::LinuxKvmDriver::default())
    }
}
