#!/usr/bin/env bash
# Signs PySand.app inside-out cleanly:
# 1. Re-signs bundled QEMU dylibs & qemu-img after install_name_tool relocations
# 2. Preserves com.apple.security.hypervisor entitlement on qemu-system-aarch64
# 3. Seals PySand.app without --deep clobbering QEMU entitlements
# Uses $APPLE_SIGNING_IDENTITY (Hardened Runtime + Timestamp) when present, else clean ad-hoc (-).
set -euo pipefail

APP_PATH="${1:?Usage: sign_macos_bundle.sh <path/to/PySand.app>}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
QEMU_ENTITLEMENTS="$SCRIPT_DIR/qemu-entitlements.plist"
IDENTITY="${APPLE_SIGNING_IDENTITY:--}"

SIGN_FLAGS=(--force --sign "$IDENTITY")
if [ "$IDENTITY" != "-" ]; then
  SIGN_FLAGS+=(--options runtime --timestamp)
fi

QEMU_DIR="$APP_PATH/Contents/Resources/resources/qemu"
if [ -d "$QEMU_DIR" ]; then
  if [ -d "$QEMU_DIR/lib" ]; then
    while IFS= read -r -d '' dylib; do
      codesign "${SIGN_FLAGS[@]}" "$dylib"
    done < <(find "$QEMU_DIR/lib" -type f -name "*.dylib" -print0)
  fi

  if [ -f "$QEMU_DIR/qemu-img" ]; then
    codesign "${SIGN_FLAGS[@]}" "$QEMU_DIR/qemu-img"
  fi

  if [ -f "$QEMU_DIR/qemu-system-x86_64" ]; then
    codesign "${SIGN_FLAGS[@]}" --entitlements "$QEMU_ENTITLEMENTS" "$QEMU_DIR/qemu-system-x86_64"
  fi

  if [ -f "$QEMU_DIR/qemu-system-aarch64" ]; then
    codesign "${SIGN_FLAGS[@]}" --entitlements "$QEMU_ENTITLEMENTS" "$QEMU_DIR/qemu-system-aarch64"
  fi
fi

codesign "${SIGN_FLAGS[@]}" "$APP_PATH"
codesign --verify --deep --strict --verbose=2 "$APP_PATH"
echo "Successfully signed and verified: $APP_PATH (identity=$IDENTITY)"
