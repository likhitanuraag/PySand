$ErrorActionPreference = "Stop"

$QemuCmd = Get-Command qemu-system-x86_64.exe -ErrorAction SilentlyContinue
$QemuCandidates = @(
  $(if ($QemuCmd) { Split-Path -Parent $QemuCmd.Source }),
  "C:\Program Files\qemu",
  "C:\ProgramData\chocolatey\lib\qemu\tools"
) | Where-Object { $_ }

$QemuDir = $QemuCandidates | Where-Object { Test-Path (Join-Path $_ "qemu-system-x86_64.exe") } | Select-Object -First 1
if (-not $QemuDir) {
  throw "Could not find qemu-system-x86_64.exe in standard install directories."
}

$Dest = Join-Path $PSScriptRoot "..\src-tauri\resources\qemu"
New-Item -ItemType Directory -Force -Path $Dest | Out-Null

Write-Host "Copying Windows QEMU binaries and runtime DLLs from $QemuDir -> $Dest"
Copy-Item (Join-Path $QemuDir "qemu-system-x86_64.exe") $Dest -Force
Copy-Item (Join-Path $QemuDir "qemu-img.exe") $Dest -Force
Get-ChildItem $QemuDir -Filter "*.dll" | Copy-Item -Destination $Dest -Force

$RomDirs = @($QemuDir, (Join-Path $QemuDir "share")) | Where-Object { Test-Path $_ }
foreach ($rdir in $RomDirs) {
  foreach ($pat in @("bios*.bin", "vgabios*.bin", "efi-*.rom", "pxe-*.rom", "kvmvapic.bin", "linuxboot*.bin", "multiboot*.bin", "qboot.rom")) {
    Get-ChildItem $rdir -Filter $pat -ErrorAction SilentlyContinue | Copy-Item -Destination $Dest -Force
  }
}

Get-ChildItem $Dest | Select-Object Name, Length
