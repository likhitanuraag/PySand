use async_trait::async_trait;
use tokio::process::{Child, Command};

use super::{
    SandboxVmDriver, VmEndpoints,
    bootstrap::{find_qemu_binary, resolve_vm_image_dir},
    free_loopback_port, spawn_agent_port_tunnel,
};
use crate::models::NetworkPolicy;

/// Windows ephemeral Linux VM driver using bundled QEMU with WHPX hardware acceleration
/// (`-snapshot` guarantees zero writes ever persist to the Windows filesystem).
#[derive(Default)]
pub struct WindowsQemuDriver {
    child: Option<Child>,
    agent_port: u16,
    vnc_ws_port: u16,
}

#[async_trait]
impl SandboxVmDriver for WindowsQemuDriver {
    async fn boot_ephemeral(&mut self, net_policy: NetworkPolicy, ram_mb: u32) -> Result<VmEndpoints, String> {
        let agent_port = free_loopback_port()?;
        let vnc_ws_port = free_loopback_port()?;

        let cache_dir = resolve_vm_image_dir();
        let rootfs = cache_dir.join("rootfs.qcow2");
        let seed = cache_dir.join("seed.iso");
        if !rootfs.exists() {
            return Err(format!(
                "Disposable VM image is not initialized at {}. Click 'Setup VM Image (No Docker)' first.",
                cache_dir.display()
            ));
        }

        let qemu_bin = find_qemu_binary().ok_or_else(|| {
            "qemu-system-x86_64.exe not found in bundled resources or PATH.".to_string()
        })?;
        let mut cmd = Command::new(&qemu_bin);
        if let Some(qdir) = qemu_bin.parent()
            && qdir.join("bios-256k.bin").exists()
        {
            cmd.arg("-L").arg(qdir);
        }
        cmd.arg("-machine")
            .arg("accel=whpx:tcg")
            .arg("-smp")
            .arg("2")
            .arg("-m")
            .arg(ram_mb.to_string())
            .arg("-snapshot")
            .arg("-nographic")
            .arg("-drive")
            .arg(format!("file={},if=virtio", rootfs.display()));
        if seed.exists() {
            cmd.arg("-drive")
                .arg(format!("file={},media=cdrom,readonly=on", seed.display()));
        }

        let netdev = match net_policy {
            NetworkPolicy::Offline => format!(
                "user,id=net0,restrict=on,hostfwd=tcp:127.0.0.1:{agent_port}-:7070,hostfwd=tcp:127.0.0.1:{vnc_ws_port}-:6080"
            ),
            _ => format!(
                "user,id=net0,hostfwd=tcp:127.0.0.1:{agent_port}-:7070,hostfwd=tcp:127.0.0.1:{vnc_ws_port}-:6080"
            ),
        };
        cmd.arg("-netdev")
            .arg(netdev)
            .arg("-device")
            .arg("virtio-net-pci,netdev=net0");

        cmd.kill_on_drop(true);
        let child = cmd
            .spawn()
            .map_err(|e| format!("Failed to launch Windows QEMU/WHPX VM: {e}"))?;

        self.child = Some(child);
        self.agent_port = agent_port;
        self.vnc_ws_port = vnc_ws_port;
        Ok(VmEndpoints {
            agent_port,
            vnc_ws_port,
        })
    }

    async fn set_network_enabled(&mut self, _enabled: bool) -> Result<(), String> {
        Ok(())
    }

    async fn open_guest_port_tunnel(&self, guest_port: u16) -> Result<u16, String> {
        spawn_agent_port_tunnel(self.agent_port, guest_port).await
    }

    async fn wipe_and_destroy(&mut self) -> Result<(), String> {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill().await;
        }
        Ok(())
    }
}
