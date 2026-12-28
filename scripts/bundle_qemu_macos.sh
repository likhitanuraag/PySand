#!/usr/bin/env bash
# Bundles Homebrew qemu-system-*, qemu-img, UEFI firmware, and non-system dylibs
# into src-tauri/resources/qemu/ so PySand.app can run offline without brew qemu.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="$ROOT_DIR/src-tauri/resources/qemu"
LIB_DIR="$OUT_DIR/lib"
mkdir -p "$LIB_DIR"

ARCH="$(uname -m)"
if [ "$ARCH" = "arm64" ] || [ "$ARCH" = "aarch64" ]; then
  QEMU_BIN="$(command -v qemu-system-aarch64)"
  UEFI_SRC="/opt/homebrew/share/qemu/edk2-aarch64-code.fd"
  [ -f "$UEFI_SRC" ] || UEFI_SRC="/usr/local/share/qemu/edk2-aarch64-code.fd"
  if [ -f "$UEFI_SRC" ]; then
    cp -f "$UEFI_SRC" "$OUT_DIR/edk2-aarch64-code.fd"
  fi
else
  QEMU_BIN="$(command -v qemu-system-x86_64)"
fi

QEMU_IMG="$(command -v qemu-img)"
cp -f "$QEMU_BIN" "$OUT_DIR/$(basename "$QEMU_BIN")"
cp -f "$QEMU_IMG" "$OUT_DIR/$(basename "$QEMU_IMG")"
chmod +x "$OUT_DIR/$(basename "$QEMU_BIN")" "$OUT_DIR/$(basename "$QEMU_IMG")"

bundle_deps() {
  local target="$1"
  local deps
  deps="$(otool -L "$target" | tail -n +2 | awk '{print $1}' | grep -E '^/(opt/homebrew|usr/local)/' || true)"
  for dep in $deps; do
    local base
    base="$(basename "$dep")"
    if [ ! -f "$LIB_DIR/$base" ]; then
      cp -f "$dep" "$LIB_DIR/$base"
      chmod 755 "$LIB_DIR/$base"
      install_name_tool -id "@executable_path/lib/$base" "$LIB_DIR/$base" || true
      bundle_deps "$LIB_DIR/$base"
    fi
    install_name_tool -change "$dep" "@executable_path/lib/$base" "$target" || true
  done
}

bundle_deps "$OUT_DIR/$(basename "$QEMU_BIN")"
bundle_deps "$OUT_DIR/$(basename "$QEMU_IMG")"

# Immediately ad-hoc re-sign modified Mach-O slices so arm64 loader never rejects invalidated install_name_tool outputs
while IFS= read -r -d '' dylib; do
  codesign --force --sign - "$dylib"
done < <(find "$LIB_DIR" -type f -name "*.dylib" -print0)
codesign --force --sign - "$OUT_DIR/$(basename "$QEMU_IMG")"
codesign --force --sign - --entitlements "$ROOT_DIR/scripts/qemu-entitlements.plist" "$OUT_DIR/$(basename "$QEMU_BIN")"

echo "Bundled self-contained QEMU into $OUT_DIR"
