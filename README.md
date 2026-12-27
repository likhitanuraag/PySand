<div align="center">
  <img src="src-tauri/icons/128x128.png" alt="PySand Icon" width="96" height="96" />
  <h1>PySand</h1>
  <p><strong>Zero-Host-Persistence Isolated Python Sandbox Studio</strong></p>
  <p>
    Drag & drop any untrusted Python script, folder, or <code>requirements.txt</code> and execute it inside a completely isolated disposable Linux VM (QEMU) or ephemeral Docker container — with live desktop &amp; web UI streaming, multi-terminal PTYs, packet/HTTPS inspection, syscall auditing, and full RAM forensics.
  </p>

  <p>
    <img alt="Tauri v2" src="https://img.shields.io/badge/Tauri-v2-24C8DB?logo=tauri&logoColor=white" />
    <img alt="React + TypeScript" src="https://img.shields.io/badge/Frontend-React_19_+_TS-61DAFB?logo=react&logoColor=black" />
    <img alt="Rust" src="https://img.shields.io/badge/Backend-Rust-DEA584?logo=rust&logoColor=black" />
    <img alt="Isolation" src="https://img.shields.io/badge/Isolation-QEMU_HVF%2FKVM%2FWHPX_%7C_Docker-38BDF8" />
    <img alt="Platforms" src="https://img.shields.io/badge/OS-macOS_%7C_Windows_%7C_Linux-94A3B8" />
  </p>
</div>

---

## Why PySand?

Running untrusted, AI-generated, or experimental Python code directly on your OS risks credential theft, filesystem damage, background persistence, and stray pip environments. **PySand** gives developers and non-coders alike a turnkey visual workspace where:

- **Nothing touches your host OS** — files are streamed over loopback TCP into RAM-backed `/run/sandbox` (`tmpfs`) inside an ephemeral QEMU `-snapshot` VM or `--tmpfs` Docker container.
- **No Docker required by default** — runs out of the box with a pre-baked Debian 12 cloud micro-VM over hardware virtualization (macOS `HVF`, Linux `KVM`, Windows `WHPX`), with optional Docker mode for NVIDIA/ROCm **GPU passthrough**.
- **Full observability built in** — inspect every packet, DNS query, TLS SNI, optional decrypted HTTPS request, `strace`/process spawn, filesystem change, live RAM heap strings/secrets, and GUI/Web windows directly inside PySand.

---

## Architecture

```mermaid
flowchart LR
  Host["PySand Desktop App<br/>(React 19 + Tauri v2 + Rust)"]
  Engine{"Isolation Engine"}
  VM["Disposable Linux VM<br/>QEMU -snapshot (tmpfs)<br/>HVF / KVM / WHPX"]
  Docker["Ephemeral Docker Container<br/>(--tmpfs /run/sandbox + optional --gpus all)"]
  Agent["In-Guest Agent (:7070)<br/>PTYs • uv • nftables • strace • AF_PACKET • MITM CA"]
  UI["UI Streaming<br/>Xvfb (:99) + openbox + x11vnc + websockify (:6080)<br/>noVNC + Tunneled Web Ports"]

  Host -->|JSON-Lines RPC over loopback TCP| Engine
  Engine -->|Default Zero-Docker| VM
  Engine -->|Optional GPU Mode| Docker
  VM --> Agent
  Docker --> Agent
  Agent -->|Live events: console, term, gui_windows, packet, http, memory, fs| Host
  Agent --> UI
  UI -->|Looped back to 127.0.0.1| Host
```

---

## Key Features

### 1. Drag & Drop Workspace & Zero-Host Coding
- **File, Folder, & Browser Drop**: Stage `.py` scripts, nested project folders, and `requirements.txt` (with automatic sanitizer for beginner lines like `pip install ...`), or load built-in **Sample Templates** (`Desktop GUI (Tkinter)`, `Web Dashboard (Flask)`, `Untrusted Script Audit`).
- **In-App File / Folder Creator (`+ File` / `+ Folder`)**: Create and edit Python scripts or folders directly inside sandbox RAM without ever saving files to your computer.
- **Bidirectional Tree Explorer**: View live `pushed` vs `generated` files/folders, inspect text or binary hex, edit files in RAM with **Line Diff** against original staged contents, **Pull** individual files, or export all generated/modified files as **`.zip`** (`Outputs`).
- **Pre-Flight Security Risk Scanner**: Statically flags `HIGH`, `MEDIUM`, and `INFO` patterns (`eval`, `exec`, `marshal.loads`, `subprocess`, `os.system`, `pty.spawn`, `AF_PACKET`, `.ssh`, `.aws`, `/etc/passwd`, `/etc/shadow`) before launching.

### 2. Multi-Engine Execution & Dynamic Tooling
- **Disposable Linux VM (Default)**: Boots Debian 12 via QEMU `-snapshot` so disk overlays vanish immediately on exit.
- **Optional Docker Container (`--gpus all`)**: Automatic capability probe (`CPU Only` vs `CPU + GPU` badge) with NVIDIA/ROCm GPU metrics via `nvidia-smi`.
- **Dynamic Per-Session OS & Python Packages**:
  - Auto-detects missing third-party Python imports (`uv pip install`) and Linux CLI tools (`nmcli` → `network-manager`, `ffmpeg`, `nmap`, `tshark`, `git`, `sqlite3`, `tesseract`, etc.) and installs them transiently into the session whenever a network policy permits.
  - **Python Version Selector**: Run against `System Default (3.11)` or dynamically provision `Python 3.10`, `3.12`, or `3.13` via `uv`.
- **Execution Controls**:
  - **Pause (`SIGSTOP`) / Resume (`SIGCONT`)** mid-execution while UI preview, RAM forensics, and telemetry stay live.
  - **Warm Re-Run**: Edit files in sandbox RAM and re-execute instantly using the already-booted VM and cached `.venv`.
  - **Args / Limits & Presets**: Configure CLI args, `KEY=VAL` environment variables, `Max Time (s)` auto-kill switch, and save/reload reusable configuration **Presets**.
  - **Complete Wipe (`Stop & Wipe` / `Wipe All`)**: Destroys QEMU processes, VM RAM overlays, and all `pysand.managed=1` Docker containers, volumes, networks, stacks, and images.

### 3. Multi-Terminal PTYs & Multi-Window UI Preview
- **Multi-Terminal Tabs (`@xterm/xterm`)**:
  - `Main Script` console with **Clear Console**, live `Python stdin`, and **OS Shell (`apt / sh`)** switcher.
  - **`+ New Terminal`** opens multiple independent interactive bash PTYs inside the sandbox with ANSI/TUI support, resize sync, `Ctrl+C`, `Ctrl+D`, and isolated working directories (auto-boots an interactive VM if idle).
- **App UI Preview (Multi-Window & Multi-Web)**:
  - **Desktop GUIs (`Tkinter`, `CustomTkinter`, `PyQt`, `PySide`, `Pygame`, `matplotlib`)**: Renders `Xvfb :99` via `noVNC`, enumerates multiple top-level X11 windows, supports **Focus** raising, and spawns isolated per-window live VNC capture tabs (`x11vnc -id <winId>`).
  - **Multiple Web UIs (`Flask`, `FastAPI`, `Streamlit`, `Gradio`)**: Continuously detects listening ports via `/proc/net/tcp` and opens a dedicated `Web :<port>` tab for each server.
  - **Grid Split, PNG Screenshot, & Clipboard Sync**: Tile active Web UIs and GUI windows side-by-side, export PNG screenshots, and push host clipboard text into X11.

### 4. Deep Network, Syscall, & RAM Forensics
- **Live Network Policy Control (Switchable Mid-Session)**:
  - `Strict Offline (No Internet)`: Air-gapped via QEMU `restrict=on` / Docker `--network=none` + `nftables`.
  - `Install Packages Only → Offline`: Installs `apt` + `uv` dependencies, then locks outbound traffic via `nftables`.
  - `Domain Allowlist Only`: Resolves allowed domains and blocks all other outbound IPv4 traffic via `nftables`.
  - `Allow Internet Only`: Permits public internet + DNS while blocking host (`10.0.2.2`) & private LAN subnets.
  - `Allow Host & LAN Network (Direct)`: Exposes host services cleanly (`host.pysand.internal` / `--network=host`).
- **Packets, DNS/SNI, & Ephemeral HTTPS MITM Inspector**:
  - Raw `AF_PACKET` capture with direction, hex/ASCII payload viewer, DNS query & TLS ClientHello SNI extraction, and **Export `.pcap`** for Wireshark.
  - Optional **HTTPS Decrypt (Ephemeral MITM)**: Spins up a temporary session-scoped local TLS MITM CA (`openssl`) inside the sandbox to inspect decrypted HTTP/HTTPS URLs, status codes, and body previews.
- **FS, Spawn & Syscall Audit**: Live file mutations (`CREATE`, `WRITE`, `DELETE`), child process `SPAWN` polling, and `strace` tracing (`EXEC`, `CONNECT`, `SYSCALL`).
- **RAM & Memory Inspector**: Process list, `/proc/<pid>/maps` regions, hex + string inspection (`/proc/<pid>/mem`), plus **Global Heap Scanner / Find Secrets** across writable memory regions.
- **1-Click Forensic Audit Report**: Exports a structured Markdown summary (`pysand-audit-report.md`) with risk findings, file inventory, DNS/HTTPS activity, syscalls, and console logs.

---

## Prerequisites

### End Users (Running Packaged App)
- **macOS (Apple Silicon / Intel)**: Install QEMU if not bundled (`brew install qemu`). Prebaked VM image is included inside `PySand.app/Contents/Resources/resources/vm-image/rootfs.qcow2`.
- **Linux**: `qemu-system-x86` (or `qemu-system-aarch64`) + KVM access (`/dev/kvm`), plus `xorriso` only if bootstrapping a fresh VM image.
- **Windows**: `qemu-system-x86_64.exe` (WHPX enabled) or Docker Desktop for Container/GPU mode.
- **Optional**: Docker Desktop / Engine (`nvidia-container-toolkit` for GPU passthrough).

### Developers (Building from Source)
- **Node.js** `>= 20` & `npm`
- **Rust** toolchain (`cargo`, `rustc`) & Tauri CLI (`@tauri-apps/cli`)
- **Platform Tauri dependencies**:
  - macOS: Xcode Command Line Tools (`hdiutil` included)
  - Linux: `libwebkit2gtk-4.1-dev libappindicator3-dev librsvg2-dev patchelf`
  - Windows: MSVC Build Tools + WebView2

---

## Quick Start (Development)

```bash
# 1. Install frontend dependencies
npm install

# 2. Typecheck & build React frontend
npm run build

# 3. Run Rust unit tests
cargo test --manifest-path src-tauri/Cargo.toml

# 4. Launch PySand in development mode
npx tauri dev
```

---

## Packaging Release Installers

### macOS (`.app` & `.dmg`)
```bash
# Optional: bundle Homebrew QEMU binaries & dylibs into src-tauri/resources/qemu/
chmod +x scripts/bundle_qemu_macos.sh && ./scripts/bundle_qemu_macos.sh

# Build PySand.app and create compressed UDZO DMG
npx tauri build --bundles app
mkdir -p src-tauri/target/release/bundle/dmg
hdiutil create -volname "PySand" \
  -srcfolder src-tauri/target/release/bundle/macos/PySand.app \
  -ov -format UDZO \
  src-tauri/target/release/bundle/dmg/PySand_0.1.0_aarch64.dmg
```

### Linux & Windows
```bash
# Linux (.AppImage & .deb)
npx tauri build --bundles appimage,deb

# Windows (.exe NSIS & .msi)
npx tauri build --bundles nsis,msi
```

Automated multi-OS builds are also configured in [`.github/workflows/release.yml`](.github/workflows/release.yml).

### Bootstrapping a Fresh Base VM Image (Optional)
If `src-tauri/resources/vm-image/rootfs.qcow2` is omitted or you want to rebuild it from Debian 12 cloud images (zero Docker required):

```bash
./vm-image/build_image_nodocker.sh ~/.cache/pysand/vm-image
```

Or click **Setup VM Image (No Docker)** directly inside PySand when prompted.

---

## Repository Structure

```text
pysand/
├── .github/workflows/release.yml   # Multi-OS Tauri build workflow (macOS, Linux, Windows)
├── scripts/bundle_qemu_macos.sh    # Self-contained Homebrew QEMU dylib bundler for macOS
├── vm-image/
│   ├── build_image_nodocker.sh     # Zero-Docker Debian 12 qcow2 + cloud-init ISO builder
│   └── guest-agent/agent.py        # In-VM/container control, PTY, sniffer, MITM & X11 agent
├── src/                            # React 19 + TypeScript UI
│   ├── api/sandbox.ts              # Tauri IPC commands & event subscriptions
│   ├── components/
│   │   ├── ConsoleWorkspace.tsx    # Main Script + multi-tab xterm.js PTYs
│   │   ├── DropZone.tsx            # Drag/drop staging + built-in Sample Templates
│   │   ├── FileExplorer.tsx        # Tree explorer, RAM editor, line diff, ZIP export
│   │   ├── MemoryInspector.tsx     # /proc/mem hex viewer & global secret/string scanner
│   │   ├── MetricsPane.tsx         # Live CPU, RAM & GPU metrics charts
│   │   ├── NetworkInspector.tsx    # Raw packets, DNS/TLS SNI/HTTPS & .pcap export
│   │   └── PreviewPane.tsx         # noVNC desktop, per-window capture, multi-web & grid view
│   ├── App.tsx                     # Topbar controls, Args/Presets drawer & state orchestration
│   └── types.ts
└── src-tauri/                      # Rust Tauri v2 backend
    ├── resources/vm-image/         # Pre-baked rootfs.qcow2
    ├── src/
    │   ├── capabilities.rs         # Host CPU, GPU, Docker & QEMU capability detection
    │   ├── commands.rs             # Lock-safe Tauri IPC command handlers
    │   ├── inspector.rs            # Pre-flight import, UI, apt CLI & static risk scanner
    │   ├── models.rs               # Shared serde models
    │   ├── monitor.rs              # Preview builder, .pcap writer & stored .zip exporter
    │   ├── engine/
    │   │   ├── mod.rs              # SandboxSession trait & telemetry multiplexer
    │   │   ├── vm_session.rs       # Disposable QEMU VM session driver
    │   │   └── docker_session.rs   # Ephemeral Docker (--tmpfs/--gpus) driver + full wipe
    │   └── vm_driver/              # Platform drivers (macOS HVF, Linux KVM, Windows WHPX)
    └── tauri.conf.json
```

---

## Security Notes

- Every VM execution runs with QEMU `-snapshot` (discarding all filesystem changes on exit) and writes staged user files into VM RAM (`/run/sandbox` `tmpfs`).
- In `Docker` mode, containers use `--rm`, `--init`, `--tmpfs /run/sandbox`, and label `pysand.managed=1` so **Stop & Wipe** cleanly erases containers, volumes, networks, and labeled images.
- Note for Wi-Fi / raw radio scripts (`nmcli dev wifi list`, monitor mode): VMs and containers receive virtualized Ethernet NICs (`virtio-net`), so physical wireless interfaces on the host OS are intentionally isolated from the sandbox.
