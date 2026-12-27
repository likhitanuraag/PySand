#!/usr/bin/env bash
# Zero-Docker VM Base Image Builder for PySand.
# Uses only curl, qemu-img, and hdiutil (macOS) / xorriso (Linux).
set -euo pipefail

CACHE_DIR="${1:-$HOME/.cache/pysand/vm-image}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
AGENT_PY="$SCRIPT_DIR/guest-agent/agent.py"

mkdir -p "$CACHE_DIR/cidata"

ARCH="$(uname -m)"
if [ "$ARCH" = "arm64" ] || [ "$ARCH" = "aarch64" ]; then
  DEB_IMG="debian-12-genericcloud-arm64.qcow2"
else
  DEB_IMG="debian-12-genericcloud-amd64.qcow2"
fi

URL="https://cloud.debian.org/images/cloud/bookworm/latest/$DEB_IMG"
BASE_QCOW="$CACHE_DIR/rootfs.qcow2"

if [ ! -f "$BASE_QCOW" ]; then
  echo "Downloading Debian 12 genericcloud ($ARCH) without Docker..."
  curl -fL "$URL" -o "$BASE_QCOW.part"
  mv "$BASE_QCOW.part" "$BASE_QCOW"
  qemu-img resize "$BASE_QCOW" 8G
fi

AGENT_B64="$(base64 < "$AGENT_PY" | tr -d '\n')"

cat > "$CACHE_DIR/cidata/meta-data" <<EOF
instance-id: pysand-vm
local-hostname: pysand-sandbox
EOF

cat > "$CACHE_DIR/cidata/user-data" <<EOF
#cloud-config
package_update: true
packages:
  - python3
  - python3-tk
  - xvfb
  - openbox
  - x11vnc
  - websockify
  - nftables
  - tcpdump
  - curl
  - strace
  - openssl
write_files:
  - path: /opt/pysand-agent/agent.py
    permissions: "0755"
    encoding: b64
    content: $AGENT_B64
  - path: /etc/systemd/system/pysand-agent.service
    permissions: "0644"
    content: |
      [Unit]
      Description=PySand Ephemeral Guest Agent
      After=local-fs.target

      [Service]
      ExecStart=/usr/bin/python3 /opt/pysand-agent/agent.py
      Restart=always

      [Install]
      WantedBy=multi-user.target
runcmd:
  - mkdir -p /run/sandbox
  - mount -t tmpfs -o size=75% tmpfs /run/sandbox || true
  - curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin sh
  - systemctl daemon-reload
  - systemctl enable --now pysand-agent.service
  - touch /etc/cloud/cloud-init.disabled
EOF

SEED_ISO="$CACHE_DIR/seed.iso"
if command -v hdiutil >/dev/null 2>&1; then
  hdiutil makehybrid -o "$SEED_ISO" -hfs -joliet -iso -default-volume-name cidata "$CACHE_DIR/cidata" >/dev/null
elif command -v xorriso >/dev/null 2>&1; then
  xorriso -as mkisofs -o "$SEED_ISO" -V cidata -J -R "$CACHE_DIR/cidata"
elif command -v genisoimage >/dev/null 2>&1; then
  genisoimage -output "$SEED_ISO" -volid cidata -joliet -rock "$CACHE_DIR/cidata"
else
  echo "Need hdiutil (macOS) or xorriso/genisoimage (Linux) to build cloud-init seed.iso" >&2
  exit 1
fi

echo "Zero-Docker VM image ready at: $CACHE_DIR"
