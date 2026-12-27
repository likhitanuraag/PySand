use std::{ffi::OsString, path::{Path, PathBuf}, process::Command};

use crate::{models::SystemCapabilities, vm_driver::bootstrap};

/// Builds a PATH environment variable that includes common Docker/credential-helper
/// directories even when PySand is launched from a macOS `.app` bundle with minimal PATH.
pub fn docker_enriched_path(bin: &Path) -> OsString {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(parent) = bin.parent() {
        if !parent.as_os_str().is_empty() {
            dirs.push(parent.to_path_buf());
        }
    }
    #[cfg(target_os = "macos")]
    {
        dirs.push(PathBuf::from("/Applications/Docker.app/Contents/Resources/bin"));
        dirs.push(PathBuf::from("/usr/local/bin"));
        dirs.push(PathBuf::from("/opt/homebrew/bin"));
    }
    if let Some(home) = std::env::var_os("HOME") {
        dirs.push(PathBuf::from(home).join(".docker/bin"));
    }
    if let Some(existing) = std::env::var_os("PATH") {
        dirs.extend(std::env::split_paths(&existing));
    }
    std::env::join_paths(dirs).unwrap_or_else(|_| std::env::var_os("PATH").unwrap_or_default())
}

pub fn docker_std_command(bin: &Path) -> Command {
    let mut cmd = Command::new(bin);
    cmd.env("PATH", docker_enriched_path(bin));
    cmd
}

pub fn find_docker_binary() -> Option<PathBuf> {
    for cand in &[
        "/Applications/Docker.app/Contents/Resources/bin/docker",
        "/usr/local/bin/docker",
        "/opt/homebrew/bin/docker",
        "/usr/bin/docker",
        "docker",
    ] {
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

fn detect_host_gpu() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("/usr/sbin/system_profiler")
            .arg("SPDisplaysDataType")
            .output()
        {
            let txt = String::from_utf8_lossy(&out.stdout);
            for line in txt.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("Chipset Model:") {
                    return Some(rest.trim().to_string());
                }
            }
        }
        None
    }
    #[cfg(not(target_os = "macos"))]
    {
        if let Ok(out) = Command::new("nvidia-smi")
            .args(["--query-gpu=name", "--format=csv,noheader"])
            .output()
        {
            if out.status.success() {
                let first = String::from_utf8_lossy(&out.stdout).lines().next().map(str::trim).unwrap_or("").to_string();
                if !first.is_empty() {
                    return Some(first);
                }
            }
        }
        None
    }
}

pub fn detect_capabilities() -> SystemCapabilities {
    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let host_gpu_name = detect_host_gpu();
    let vm = bootstrap::check_vm_readiness();

    let docker_bin = find_docker_binary();
    let docker_installed = docker_bin.is_some();
    let mut docker_running = false;
    let mut docker_gpu_runtime = false;

    if let Some(bin) = docker_bin {
        if let Ok(out) = docker_std_command(&bin)
            .args(["info", "--format", "{{.OSType}} {{json .Runtimes}}"])
            .output()
        {
            if out.status.success() {
                docker_running = true;
                let info = String::from_utf8_lossy(&out.stdout);
                // NVIDIA runtime (`nvidia`) or CDI/GPU devices on Linux/Windows-WSL2
                if !cfg!(target_os = "macos")
                    && (info.contains("nvidia") || PathBuf::from("/dev/kfd").exists())
                {
                    docker_gpu_runtime = true;
                }
            }
        }
    }

    let (gpu_supported, compute_label, gpu_reason) = if cfg!(target_os = "macos") {
        let gpu_label = host_gpu_name.as_deref().unwrap_or("Apple GPU");
        (
            false,
            "CPU Only".to_string(),
            format!(
                "{gpu_label} detected on macOS: Linux VMs and Docker Linux containers cannot access Apple Metal GPUs. Only CPU execution is supported inside isolated Linux sandboxes."
            ),
        )
    } else if docker_gpu_runtime {
        (
            true,
            "CPU + GPU".to_string(),
            format!(
                "{} with Docker GPU runtime ready (--gpus all supported).",
                host_gpu_name.as_deref().unwrap_or("GPU")
            ),
        )
    } else if !docker_installed {
        (
            false,
            "CPU Only".to_string(),
            "Docker not found; GPU passthrough requires Docker + NVIDIA/ROCm container runtime on Linux/Windows.".to_string(),
        )
    } else if !docker_running {
        (
            false,
            "CPU Only".to_string(),
            "Docker daemon is not running; start Docker to enable GPU capability checks.".to_string(),
        )
    } else {
        (
            false,
            "CPU Only".to_string(),
            "No Docker GPU runtime (nvidia-container-toolkit / ROCm) detected.".to_string(),
        )
    };

    SystemCapabilities {
        compute_label,
        gpu_supported,
        gpu_reason,
        host_os: std::env::consts::OS.to_string(),
        host_arch: std::env::consts::ARCH.to_string(),
        cpu_cores,
        host_gpu_name,
        docker_installed,
        docker_running,
        docker_gpu_runtime,
        qemu_available: vm.hypervisor_available,
        vm_image_ready: vm.image_ready,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capabilities_report_has_valid_compute_label() {
        let caps = detect_capabilities();
        assert!(caps.cpu_cores >= 1);
        assert!(caps.compute_label == "CPU Only" || caps.compute_label == "CPU + GPU");
        if cfg!(target_os = "macos") {
            assert!(!caps.gpu_supported);
        }
    }
}
