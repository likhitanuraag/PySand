use std::{fs, path::PathBuf, sync::RwLock};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::Utc;
use tauri::{AppHandle, Emitter};
use tokio::process::Command;

use crate::models::{ConsoleLine, VmReadiness};

const GUEST_AGENT_PY: &str = include_str!("../../../vm-image/guest-agent/agent.py");

static CAPSULE_VM_OVERRIDE_DIR: RwLock<Option<PathBuf>> = RwLock::new(None);
static APP_RESOURCE_DIR: RwLock<Option<PathBuf>> = RwLock::new(None);

pub fn set_app_resource_dir(dir: PathBuf) {
    if let Ok(mut g) = APP_RESOURCE_DIR.write() {
        *g = Some(dir);
    }
}

pub fn set_capsule_vm_dir_override(dir: Option<PathBuf>) {
    if let Ok(mut g) = CAPSULE_VM_OVERRIDE_DIR.write() {
        *g = dir;
    }
}

pub fn clear_capsule_vm_dir_override() {
    let old = CAPSULE_VM_OVERRIDE_DIR
        .write()
        .ok()
        .and_then(|mut g| g.take());
    if let Some(dir) = old {
        let _ = fs::remove_dir_all(dir);
    }
}

pub fn vm_cache_dir() -> PathBuf {
    let base = std::env::var_os("HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("LOCALAPPDATA").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join(".cache").join("pysand").join("vm-image")
}

/// Resolves the active VM image directory, preferring any capsule-bundled VM extracted
/// for an offline/portable `.pysexe`, then the image bundled inside the app
/// (`PySand.app/Contents/Resources/resources/vm-image` or `src-tauri/resources/vm-image`),
/// and falling back to `~/.cache/pysand/vm-image`.
pub fn resolve_vm_image_dir() -> PathBuf {
    if let Ok(guard) = CAPSULE_VM_OVERRIDE_DIR.read()
        && let Some(dir) = guard.as_ref()
        && dir.join("rootfs.qcow2").exists()
    {
        return dir.clone();
    }
    let mut candidates = Vec::new();
    if let Ok(guard) = APP_RESOURCE_DIR.read()
        && let Some(res_dir) = guard.as_ref()
    {
        candidates.push(res_dir.join("resources/vm-image"));
        candidates.push(res_dir.join("vm-image"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            // macOS .app bundle: Contents/MacOS/pysand -> Contents/Resources/resources/vm-image
            candidates.push(dir.join("../Resources/resources/vm-image"));
            candidates.push(dir.join("../Resources/vm-image"));
            // Linux .deb / AppImage paths
            candidates.push(dir.join("../lib/PySand/resources/vm-image"));
            candidates.push(dir.join("../lib/pysand/resources/vm-image"));
            // Windows / Linux adjacent resources
            candidates.push(dir.join("resources/vm-image"));
            candidates.push(dir.join("vm-image"));
        }
    }
    candidates.push(PathBuf::from("/usr/lib/PySand/resources/vm-image"));
    candidates.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources/vm-image"));
    candidates.push(vm_cache_dir());

    for cand in &candidates {
        if cand.join("rootfs.qcow2").exists() {
            return cand.clone();
        }
    }
    vm_cache_dir()
}

fn bundled_qemu_candidate(filename: &str) -> Option<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(guard) = APP_RESOURCE_DIR.read()
        && let Some(res_dir) = guard.as_ref()
    {
        dirs.push(res_dir.join("resources/qemu"));
        dirs.push(res_dir.join("qemu"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            dirs.push(dir.join("../Resources/resources/qemu"));
            dirs.push(dir.join("../lib/PySand/resources/qemu"));
            dirs.push(dir.join("resources/qemu"));
            dirs.push(dir.join("qemu"));
        }
    }
    dirs.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources/qemu"));
    dirs.into_iter().map(|d| d.join(filename)).find(|p| p.exists())
}

pub fn find_qemu_binary() -> Option<PathBuf> {
    let bundled_name = if cfg!(target_os = "windows") {
        "qemu-system-x86_64.exe"
    } else if cfg!(target_arch = "aarch64") {
        "qemu-system-aarch64"
    } else {
        "qemu-system-x86_64"
    };
    if let Some(bundled) = bundled_qemu_candidate(bundled_name) {
        return Some(bundled);
    }

    let candidates: &[&str] = if cfg!(target_os = "macos") {
        if cfg!(target_arch = "aarch64") {
            &[
                "/opt/homebrew/bin/qemu-system-aarch64",
                "/usr/local/bin/qemu-system-aarch64",
                "qemu-system-aarch64",
            ]
        } else {
            &[
                "/opt/homebrew/bin/qemu-system-x86_64",
                "/usr/local/bin/qemu-system-x86_64",
                "qemu-system-x86_64",
            ]
        }
    } else if cfg!(target_os = "windows") {
        &["qemu-system-x86_64.exe"]
    } else if cfg!(target_arch = "aarch64") {
        &["/usr/bin/qemu-system-aarch64", "qemu-system-aarch64"]
    } else {
        &["/usr/bin/qemu-system-x86_64", "qemu-system-x86_64"]
    };

    for cand in candidates {
        let p = PathBuf::from(cand);
        if p.is_absolute() && p.exists() {
            return Some(p);
        }
        if let Some(path_var) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let full = dir.join(cand);
                if full.exists() {
                    return Some(full);
                }
            }
        }
    }
    None
}

pub fn find_qemu_img_binary() -> PathBuf {
    let bundled_name = if cfg!(target_os = "windows") {
        "qemu-img.exe"
    } else {
        "qemu-img"
    };
    if let Some(bundled) = bundled_qemu_candidate(bundled_name) {
        return bundled;
    }
    for cand in &[
        "/opt/homebrew/bin/qemu-img",
        "/usr/local/bin/qemu-img",
        "/usr/bin/qemu-img",
        "qemu-img",
    ] {
        let p = PathBuf::from(cand);
        if p.is_absolute() && p.exists() {
            return p;
        }
    }
    PathBuf::from("qemu-img")
}

pub fn find_aarch64_uefi_fd() -> Option<PathBuf> {
    if let Some(bundled) = bundled_qemu_candidate("edk2-aarch64-code.fd") {
        return Some(bundled);
    }
    for cand in &[
        "/opt/homebrew/share/qemu/edk2-aarch64-code.fd",
        "/usr/local/share/qemu/edk2-aarch64-code.fd",
        "/usr/share/AAVMF/AAVMF_CODE.fd",
        "/usr/share/qemu-efi-aarch64/QEMU_EFI.fd",
    ] {
        let p = PathBuf::from(cand);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

pub fn check_vm_readiness() -> VmReadiness {
    let dir = resolve_vm_image_dir();
    let rootfs = dir.join("rootfs.qcow2");
    let qemu = find_qemu_binary();

    let (hypervisor_available, hypervisor_detail) = match qemu {
        Some(bin) => (true, format!("QEMU ready ({})", bin.display())),
        None => (
            false,
            "QEMU binary not found (install qemu via brew/apt/winget; zero Docker required)".to_string(),
        ),
    };

    VmReadiness {
        hypervisor_available,
        hypervisor_detail,
        image_ready: rootfs.exists(),
        image_path: dir.display().to_string(),
    }
}

fn emit_log(app: &AppHandle, text: impl Into<String>) {
    let _ = app.emit(
        "sandbox://console",
        ConsoleLine {
            timestamp: Utc::now().format("%H:%M:%S").to_string(),
            stream: "system".to_string(),
            text: text.into(),
        },
    );
}

/// Downloads Debian 12 genericcloud qcow2 and builds a cloud-init `seed.iso` with `agent.py`
/// using zero Docker — only `curl`, `qemu-img`, and `hdiutil` / `xorriso`.
pub async fn bootstrap_vm_image(app: &AppHandle) -> Result<VmReadiness, String> {
    let dir = vm_cache_dir();
    let cidata = dir.join("cidata");
    fs::create_dir_all(&cidata).map_err(|e| format!("Failed to create {}: {e}", cidata.display()))?;

    let rootfs = dir.join("rootfs.qcow2");
    if !rootfs.exists() {
        let img_name = if cfg!(target_arch = "aarch64") {
            "debian-12-genericcloud-arm64.qcow2"
        } else {
            "debian-12-genericcloud-amd64.qcow2"
        };
        let url = format!("https://cloud.debian.org/images/cloud/bookworm/latest/{img_name}");
        let part = dir.join("rootfs.qcow2.part");
        emit_log(app, format!("Downloading {url} (zero Docker)..."));

        let status = Command::new("curl")
            .args(["-fL", &url, "-o"])
            .arg(&part)
            .status()
            .await
            .map_err(|e| format!("Failed to run curl: {e}"))?;
        if !status.success() {
            return Err(format!("Download failed with exit status {status}"));
        }
        fs::rename(&part, &rootfs).map_err(|e| e.to_string())?;

        emit_log(app, "Resizing ephemeral base image to 8 GB...");
        let qimg = find_qemu_img_binary();
        let resize = Command::new(&qimg)
            .arg("resize")
            .arg(&rootfs)
            .arg("8G")
            .status()
            .await
            .map_err(|e| format!("Failed to run qemu-img: {e}"))?;
        if !resize.success() {
            return Err("qemu-img resize failed".to_string());
        }
    }

    let agent_b64 = BASE64.encode(GUEST_AGENT_PY.as_bytes());
    fs::write(
        cidata.join("meta-data"),
        "instance-id: pysand-vm\nlocal-hostname: pysand-sandbox\n",
    )
    .map_err(|e| e.to_string())?;

    let user_data = format!(
        "#cloud-config\n\
         package_update: true\n\
         packages:\n\
         - python3\n\
         - python3-tk\n\
         - xvfb\n\
         - openbox\n\
         - x11vnc\n\
         - websockify\n\
         - nftables\n\
         - tcpdump\n\
         - curl\n\
         write_files:\n\
         - path: /opt/pysand-agent/agent.py\n\
           permissions: \"0755\"\n\
           encoding: b64\n\
           content: {agent_b64}\n\
         - path: /etc/systemd/system/pysand-agent.service\n\
           permissions: \"0644\"\n\
           content: |\n\
             [Unit]\n\
             Description=PySand Ephemeral Guest Agent\n\
             After=local-fs.target\n\
             [Service]\n\
             ExecStart=/usr/bin/python3 /opt/pysand-agent/agent.py\n\
             Restart=always\n\
             [Install]\n\
             WantedBy=multi-user.target\n\
         runcmd:\n\
         - mkdir -p /run/sandbox\n\
         - mount -t tmpfs -o size=75% tmpfs /run/sandbox || true\n\
         - curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin sh\n\
         - systemctl daemon-reload\n\
         - systemctl enable --now pysand-agent.service\n\
         - touch /etc/cloud/cloud-init.disabled\n"
    );
    fs::write(cidata.join("user-data"), user_data).map_err(|e| e.to_string())?;

    let seed_iso = dir.join("seed.iso");
    emit_log(app, "Building cloud-init seed.iso (no Docker)...");
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("/usr/bin/hdiutil")
            .args(["makehybrid", "-o"])
            .arg(&seed_iso)
            .args(["-hfs", "-joliet", "-iso", "-default-volume-name", "cidata"])
            .arg(&cidata)
            .output()
            .await
            .map_err(|e| format!("Failed to run hdiutil: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "hdiutil failed: {}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let out = Command::new("xorriso")
            .args(["-as", "mkisofs", "-o"])
            .arg(&seed_iso)
            .args(["-V", "cidata", "-J", "-R"])
            .arg(&cidata)
            .output()
            .await
            .map_err(|e| format!("Failed to run xorriso: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "xorriso failed: {}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
    }

    emit_log(app, format!("Zero-Docker VM base image ready at {}", dir.display()));
    Ok(check_vm_readiness())
}
