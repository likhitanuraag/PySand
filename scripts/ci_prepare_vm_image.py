import argparse
import json
import os
import platform
import shutil
import socket
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PORT = 45299


def rpc(req: dict, timeout: float = 5.0) -> dict:
    with socket.create_connection(("127.0.0.1", PORT), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall((json.dumps(req) + "\n").encode("utf-8"))
        buf = b""
        while b"\n" not in buf:
            c = sock.recv(65536)
            if not c:
                break
            buf += c
        return json.loads(buf.split(b"\n", 1)[0].decode("utf-8"))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", required=True)
    args = parser.parse_args()

    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"Building base image via build_image_nodocker.sh into {out_dir}...")
    subprocess.run(["bash", str(ROOT / "vm-image/build_image_nodocker.sh"), str(out_dir)], check=True)

    rootfs = out_dir / "rootfs.qcow2"
    seed = out_dir / "seed.iso"
    system = platform.system()
    machine = platform.machine().lower()

    if machine in ("arm64", "aarch64"):
        ovmf = next(
            (
                p
                for p in (
                    "/opt/homebrew/share/qemu/edk2-aarch64-code.fd",
                    "/usr/local/share/qemu/edk2-aarch64-code.fd",
                    "/usr/share/AAVMF/AAVMF_CODE.fd",
                )
                if Path(p).exists()
            ),
            None,
        )
        if not ovmf:
            raise RuntimeError("Missing UEFI firmware edk2-aarch64-code.fd")
        cmd = [
            "qemu-system-aarch64",
            "-M", "virt,highmem=on",
            "-cpu", "host" if system == "Darwin" else "cortex-a72",
            "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf}",
            "-accel", "hvf" if system == "Darwin" else "tcg",
            "-smp", "2",
            "-m", "1536",
            "-nographic",
            "-drive", f"file={rootfs},if=virtio",
            "-drive", f"file={seed},media=cdrom,readonly=on",
            "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{PORT}-:7070",
            "-device", "virtio-net-pci,netdev=net0",
        ]
    else:
        accel = "accel=kvm:tcg" if Path("/dev/kvm").exists() else "accel=tcg"
        cmd = [
            "qemu-system-x86_64",
            "-machine", accel,
            "-smp", "2",
            "-m", "1536",
            "-nographic",
            "-drive", f"file={rootfs},if=virtio",
            "-drive", f"file={seed},media=cdrom,readonly=on",
            "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{PORT}-:7070",
            "-device", "virtio-net-pci,netdev=net0",
        ]

    print("Booting VM once to complete cloud-init + pre-bake guest agent & tools:", " ".join(cmd))
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        deadline = time.time() + 420.0
        ready = False
        while time.time() < deadline:
            if proc.poll() is not None:
                out = proc.stdout.read().decode("utf-8", errors="replace") if proc.stdout else ""
                raise RuntimeError(f"QEMU exited early ({proc.returncode}):\n{out[-2000:]}")
            try:
                if rpc({"op": "list_files"}, timeout=2.0).get("ok"):
                    ready = True
                    break
            except Exception:
                time.sleep(2.0)

        if not ready:
            raise RuntimeError("Timed out waiting for cloud-init + PySand guest agent during CI bake")

        print("Guest agent online! Finalizing filesystem & shutting down VM cleanly...")
        rpc(
            {
                "op": "shell",
                "command": "cloud-init status --wait >/dev/null 2>&1 || true; apt-get clean || true; rm -rf /var/lib/apt/lists/*; sync && sleep 1 && poweroff -f",
            },
            timeout=15.0,
        )
        proc.wait(timeout=90)
    finally:
        if proc.poll() is None:
            proc.kill()

    shutil.rmtree(out_dir / "cidata", ignore_errors=True)
    seed.unlink(missing_ok=True)

    compressed = out_dir / "rootfs.compressed.qcow2"
    print("Compressing pre-baked rootfs.qcow2 via qemu-img convert -c...")
    subprocess.run(
        ["qemu-img", "convert", "-f", "qcow2", "-O", "qcow2", "-c", str(rootfs), str(compressed)],
        check=True,
    )
    compressed.replace(rootfs)
    size_mb = rootfs.stat().st_size / (1024 * 1024)
    print(f"Pre-baked compact VM ready: {rootfs} ({size_mb:.1f} MB)")


if __name__ == "__main__":
    main()
