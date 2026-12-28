import argparse
import os
import platform
import re
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run(cmd: list[str], **kwargs) -> None:
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True, **kwargs)


def out(cmd: list[str]) -> str:
    return subprocess.check_output(cmd, text=True).strip()


def find_root_partition(loop_dev: str) -> tuple[str, str]:
    dev_name = Path(loop_dev).name
    candidates = sorted(Path("/dev").glob(f"{dev_name}p*"))
    for cand in candidates:
        cstr = str(cand)
        fstype = subprocess.run(
            ["sudo", "blkid", "-o", "value", "-s", "TYPE", cstr],
            capture_output=True,
            text=True,
        ).stdout.strip()
        if fstype == "ext4":
            m = re.search(r"p(\d+)$", cstr)
            if m:
                return cstr, m.group(1)
    raise RuntimeError(f"Could not find ext4 root partition on {loop_dev} (checked {candidates})")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--arch", choices=["amd64", "arm64"], required=True)
    parser.add_argument("--out-dir", required=True)
    args = parser.parse_args()

    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    work_dir = out_dir / "_work"
    work_dir.mkdir(parents=True, exist_ok=True)

    deb_img = (
        "debian-12-genericcloud-arm64.qcow2"
        if args.arch == "arm64"
        else "debian-12-genericcloud-amd64.qcow2"
    )
    url = f"https://cloud.debian.org/images/cloud/bookworm/latest/{deb_img}"
    base_qcow = work_dir / deb_img
    raw_disk = work_dir / "disk.raw"
    mnt_dir = work_dir / "mnt"
    mnt_dir.mkdir(parents=True, exist_ok=True)

    run(["curl", "-fL", url, "-o", str(base_qcow)])
    run(["qemu-img", "convert", "-f", "qcow2", "-O", "raw", str(base_qcow), str(raw_disk)])
    base_qcow.unlink(missing_ok=True)
    run(["qemu-img", "resize", "-f", "raw", str(raw_disk), "8G"])

    loop_dev = out(["sudo", "losetup", "-Pf", "--show", str(raw_disk)])
    mounts_to_undo: list[Path] = []
    copied_qemu_static: Path | None = None
    orig_resolv_backup: bytes | None = None
    resolv_was_symlink = False
    resolv_link_target: str | None = None

    try:
        part_dev, part_num = find_root_partition(loop_dev)
        subprocess.run(["sudo", "growpart", loop_dev, part_num], check=False)
        subprocess.run(["sudo", "partprobe", loop_dev], check=False)
        subprocess.run(["sudo", "e2fsck", "-f", "-y", part_dev], check=False)
        run(["sudo", "resize2fs", part_dev])

        run(["sudo", "mount", part_dev, str(mnt_dir)])
        mounts_to_undo.append(mnt_dir)

        if args.arch == "arm64" and platform.machine().lower() not in ("arm64", "aarch64"):
            qemu_static = Path("/usr/bin/qemu-aarch64-static")
            if not qemu_static.exists():
                raise RuntimeError("Missing /usr/bin/qemu-aarch64-static (install qemu-user-static)")
            dest_q = mnt_dir / "usr/bin/qemu-aarch64-static"
            run(["sudo", "cp", "-f", str(qemu_static), str(dest_q)])
            copied_qemu_static = dest_q

        for sub in ("dev", "dev/pts", "proc", "sys"):
            target = mnt_dir / sub
            target.mkdir(parents=True, exist_ok=True)
            run(["sudo", "mount", "--bind", f"/{sub}", str(target)])
            mounts_to_undo.append(target)

        resolv_path = mnt_dir / "etc/resolv.conf"
        if resolv_path.is_symlink():
            resolv_was_symlink = True
            resolv_link_target = os.readlink(resolv_path)
            run(["sudo", "rm", "-f", str(resolv_path)])
        elif resolv_path.exists():
            orig_resolv_backup = resolv_path.read_bytes()
        subprocess.run(
            ["sudo", "tee", str(resolv_path)],
            input="nameserver 1.1.1.1\nnameserver 8.8.8.8\n",
            text=True,
            stdout=subprocess.DEVNULL,
            check=True,
        )

        # Install guest agent + systemd unit
        agent_src = ROOT / "vm-image/guest-agent/agent.py"
        agent_dir = mnt_dir / "opt/pysand-agent"
        run(["sudo", "mkdir", "-p", str(agent_dir)])
        run(["sudo", "cp", "-f", str(agent_src), str(agent_dir / "agent.py")])
        run(["sudo", "chmod", "0755", str(agent_dir / "agent.py")])

        unit_txt = (
            "[Unit]\n"
            "Description=PySand Ephemeral Guest Agent\n"
            "After=local-fs.target\n\n"
            "[Service]\n"
            "ExecStart=/usr/bin/python3 /opt/pysand-agent/agent.py\n"
            "Restart=always\n\n"
            "[Install]\n"
            "WantedBy=multi-user.target\n"
        )
        subprocess.run(
            ["sudo", "tee", str(mnt_dir / "etc/systemd/system/pysand-agent.service")],
            input=unit_txt,
            text=True,
            stdout=subprocess.DEVNULL,
            check=True,
        )

        chroot_script = """
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \\
  python3 python3-tk xvfb openbox x11vnc websockify \\
  nftables tcpdump curl strace openssl ca-certificates
curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin sh
mkdir -p /etc/systemd/system/multi-user.target.wants /run/sandbox
ln -sf /etc/systemd/system/pysand-agent.service /etc/systemd/system/multi-user.target.wants/pysand-agent.service
touch /etc/cloud/cloud-init.disabled
apt-get clean
rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/*
sync
"""
        run(["sudo", "chroot", str(mnt_dir), "/bin/bash", "-ec", chroot_script])

        # Restore resolv.conf cleanly
        if resolv_was_symlink and resolv_link_target:
            run(["sudo", "ln", "-sf", resolv_link_target, str(resolv_path)])
        elif orig_resolv_backup is not None:
            subprocess.run(
                ["sudo", "tee", str(resolv_path)],
                input=orig_resolv_backup,
                stdout=subprocess.DEVNULL,
                check=True,
            )

        if copied_qemu_static and copied_qemu_static.exists():
            run(["sudo", "rm", "-f", str(copied_qemu_static)])
    finally:
        for mnt in reversed(mounts_to_undo):
            subprocess.run(["sudo", "umount", "-lf", str(mnt)], check=False)
        subprocess.run(["sudo", "losetup", "-d", loop_dev], check=False)

    final_qcow = out_dir / "rootfs.qcow2"
    print(f"Converting & compressing {raw_disk} -> {final_qcow}...")
    run(["qemu-img", "convert", "-f", "raw", "-O", "qcow2", "-c", str(raw_disk), str(final_qcow)])
    shutil.rmtree(work_dir, ignore_errors=True)
    size_mb = final_qcow.stat().st_size / (1024 * 1024)
    print(f"Pre-baked compact {args.arch} VM ready: {final_qcow} ({size_mb:.1f} MB)")


if __name__ == "__main__":
    main()
