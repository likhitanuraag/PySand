import { useState } from "react";
import { Archive, Box, History, Package, RotateCcw, Save, ShieldCheck, X } from "lucide-react";
import type { PysexeManifest, PysexeSaveResult } from "../types";

interface PysexeModalProps {
  mode: "create" | "manage";
  activePath: string | null;
  activeManifest: PysexeManifest | null;
  defaultName: string;
  entrypoint: string;
  networkPolicy: string;
  fileCount: number;
  pipPackagesCount: number;
  hasActiveSession: boolean;
  autoRunOnOpen: boolean;
  setAutoRunOnOpen: (v: boolean) => void;
  retainFullLogs: boolean;
  setRetainFullLogs: (v: boolean) => void;
  includeVenv: boolean;
  setIncludeVenv: (v: boolean) => void;
  includeVmImage: boolean;
  setIncludeVmImage: (v: boolean) => void;
  saving: boolean;
  lastSaveResult: PysexeSaveResult | null;
  onClose: () => void;
  onCreateNew: (params: {
    name: string;
    revisionNote: string;
    saveSnapshotLabel: string | null;
  }) => Promise<void>;
  onUpdateExisting: (params: {
    revisionNote: string;
    saveSnapshotLabel: string | null;
  }) => Promise<void>;
  onRestoreSnapshot: (snapshotId: string) => Promise<void>;
}

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function PysexeModal({
  mode,
  activePath,
  activeManifest,
  defaultName,
  entrypoint,
  networkPolicy,
  fileCount,
  pipPackagesCount,
  hasActiveSession,
  autoRunOnOpen,
  setAutoRunOnOpen,
  retainFullLogs,
  setRetainFullLogs,
  includeVenv,
  setIncludeVenv,
  includeVmImage,
  setIncludeVmImage,
  saving,
  lastSaveResult,
  onClose,
  onCreateNew,
  onUpdateExisting,
  onRestoreSnapshot,
}: PysexeModalProps) {
  const [name, setName] = useState(activeManifest?.name || defaultName || "my-sandbox-app");
  const [revisionNote, setRevisionNote] = useState(
    mode === "create" ? "Initial .pysexe capsule" : "Saved workspace updates",
  );
  const [alsoSnapshot, setAlsoSnapshot] = useState(false);
  const [snapshotLabel, setSnapshotLabel] = useState(`v${(activeManifest?.snapshots.length ?? 0) + 1}`);

  const canBundleVenv = hasActiveSession || Boolean(activeManifest?.hasBundledVenv);

  return (
    <div
      style={{
        position: "fixed",
        inset: 0,
        zIndex: 80,
        background: "rgba(0, 0, 0, 0.55)",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        padding: 20,
      }}
      onClick={onClose}
    >
      <div
        onClick={(e) => e.stopPropagation()}
        style={{
          width: "min(660px, 100%)",
          maxHeight: "90vh",
          display: "flex",
          flexDirection: "column",
          background: "var(--bg-surface)",
          border: "1px solid var(--border-strong)",
          borderRadius: 10,
          boxShadow: "0 20px 50px rgba(0,0,0,0.45)",
          overflow: "hidden",
        }}
      >
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            padding: "12px 16px",
            background: "var(--bg-topbar)",
            borderBottom: "1px solid var(--border)",
          }}
        >
          <span style={{ display: "inline-flex", alignItems: "center", gap: 8, fontWeight: 700, fontSize: 14 }}>
            <Box size={16} color="var(--accent-fg)" />
            {mode === "create" ? "Create .pysexe Capsule" : "Manage & Update .pysexe Capsule"}
          </span>
          <button type="button" onClick={onClose} style={{ padding: "4px 7px" }}>
            <X size={13} />
          </button>
        </div>

        <div className="scroll-area" style={{ padding: 16, display: "flex", flexDirection: "column", gap: 12 }}>
          <div
            style={{
              padding: "10px 12px",
              borderRadius: 8,
              background: "var(--bg-elevated)",
              border: "1px solid var(--border)",
              fontSize: 12,
              lineHeight: 1.5,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 6, fontWeight: 600, color: "var(--ok-fg)" }}>
              <ShieldCheck size={14} /> Compact by Default — Opt-In Full Logs &amp; Offline Runtime
            </div>
            <div style={{ color: "var(--text-muted)", marginTop: 4 }}>
              Bundles your <b>{fileCount}</b> workspace files, Python/apt config, pinned{" "}
              <b>{pipPackagesCount}</b> pip specs, network rules (<code>{networkPolicy}</code>), and entrypoint (
              <code>{entrypoint}</code>) with Deflate compression. Heavy logs, <code>.venv</code>, and the complete
              Linux VM image stay excluded unless you explicitly enable them below.
            </div>
            {activeManifest && (activeManifest.hasBundledVenv || activeManifest.hasBundledVm) && (
              <div style={{ marginTop: 6, display: "flex", gap: 6, flexWrap: "wrap" }}>
                {activeManifest.hasBundledVenv && (
                  <span className="badge badge-info">
                    Embedded .venv ({formatSize(activeManifest.bundledVenvBytes)})
                  </span>
                )}
                {activeManifest.hasBundledVm && (
                  <span className="badge badge-warn">
                    Embedded Linux VM ({formatSize(activeManifest.bundledVmBytes)})
                  </span>
                )}
              </div>
            )}
          </div>

          {activePath && (
            <div style={{ fontSize: 11, color: "var(--text-muted)" }}>
              <b>Active File:</b> <code>{activePath}</code>
            </div>
          )}

          {lastSaveResult && (
            <div
              style={{
                padding: "8px 12px",
                borderRadius: 6,
                background: "var(--ok-bg)",
                color: "var(--ok-fg)",
                fontSize: 12,
              }}
            >
              Saved <b>{lastSaveResult.fileCount}</b> workspace files:{" "}
              <b>{formatSize(lastSaveResult.compressedBytes)}</b> total <code>.pysexe</code> size (workspace raw{" "}
              {formatSize(lastSaveResult.rawBytes)}
              {lastSaveResult.skippedBloatCount > 0
                ? `, skipped ${lastSaveResult.skippedBloatCount} bloat files`
                : ""}
              {lastSaveResult.manifest.hasBundledVenv ? " + bundled .venv" : ""}
              {lastSaveResult.manifest.hasBundledVm ? " + complete Linux VM" : ""}).
            </div>
          )}

          {mode === "create" && (
            <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
              <span style={{ color: "var(--text-muted)", fontWeight: 600 }}>Capsule Name</span>
              <input
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. wifi-scanner-tool"
              />
            </label>
          )}

          <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
            <span style={{ color: "var(--text-muted)", fontWeight: 600 }}>Revision Note</span>
            <input
              type="text"
              value={revisionNote}
              onChange={(e) => setRevisionNote(e.target.value)}
              placeholder="Describe what changed in this version..."
            />
          </label>

          <div
            style={{
              display: "flex",
              flexDirection: "column",
              gap: 8,
              fontSize: 12,
              padding: "10px 12px",
              borderRadius: 8,
              background: "var(--bg-input)",
              border: "1px solid var(--border)",
            }}
          >
            <div style={{ fontSize: 11, fontWeight: 700, color: "var(--text-dim)" }}>
              CAPSULE OPTIONS (ALL HEAVY OPTIONS OFF BY DEFAULT)
            </div>

            <label style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
              <input
                type="checkbox"
                checked={autoRunOnOpen}
                onChange={(e) => setAutoRunOnOpen(e.target.checked)}
              />
              Auto-execute isolated sandbox immediately when double-clicked
            </label>

            <label style={{ display: "inline-flex", alignItems: "flex-start", gap: 8 }}>
              <input
                type="checkbox"
                checked={retainFullLogs}
                onChange={(e) => setRetainFullLogs(e.target.checked)}
                style={{ marginTop: 2 }}
              />
              <span>
                <b>Retain all telemetry &amp; log data across all tabs</b> (Console, Packets, HTTP/S, CPU/GPU Metrics,
                RAM Snapshot, FS &amp; Activity)
              </span>
            </label>

            <label
              style={{
                display: "inline-flex",
                alignItems: "flex-start",
                gap: 8,
                opacity: canBundleVenv ? 1 : 0.6,
              }}
              title={
                canBundleVenv
                  ? "Streams the active sandbox .venv (tar.gz) inside .pysexe so offline runs need zero pip downloads"
                  : "Run your project once so a sandbox .venv exists before bundling it"
              }
            >
              <input
                type="checkbox"
                checked={includeVenv}
                disabled={!canBundleVenv}
                onChange={(e) => setIncludeVenv(e.target.checked)}
                style={{ marginTop: 2 }}
              />
              <span>
                <b>Include sandbox .venv</b> (bundles installed Python packages for strict-offline execution; increases
                file size)
              </span>
            </label>

            <label style={{ display: "inline-flex", alignItems: "flex-start", gap: 8 }}>
              <input
                type="checkbox"
                checked={includeVmImage}
                onChange={(e) => setIncludeVmImage(e.target.checked)}
                style={{ marginTop: 2 }}
              />
              <span>
                <b>Include complete Linux VM image (rootfs.qcow2)</b> (~800 MB self-contained OS image for air-gapped
                machines)
              </span>
            </label>

            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap", paddingTop: 2 }}>
              <label style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                <input
                  type="checkbox"
                  checked={alsoSnapshot}
                  onChange={(e) => setAlsoSnapshot(e.target.checked)}
                />
                Save embedded rollback workspace snapshot inside <code>.pysexe</code>
              </label>
              {alsoSnapshot && (
                <input
                  type="text"
                  value={snapshotLabel}
                  onChange={(e) => setSnapshotLabel(e.target.value)}
                  placeholder="Snapshot label (e.g. v1-working)"
                  style={{ width: 170, fontSize: 11 }}
                />
              )}
            </div>
          </div>

          {activeManifest && activeManifest.snapshots.length > 0 && (
            <div style={{ borderTop: "1px solid var(--border)", paddingTop: 10 }}>
              <div style={{ fontSize: 11, fontWeight: 700, color: "var(--text-dim)", marginBottom: 6 }}>
                <Archive size={12} style={{ verticalAlign: "middle", marginRight: 5 }} />
                EMBEDDED ROLLBACK SNAPSHOTS ({activeManifest.snapshots.length})
              </div>
              <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                {activeManifest.snapshots.map((s) => (
                  <div
                    key={s.id}
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      padding: "6px 10px",
                      borderRadius: 6,
                      background: "var(--bg-input)",
                      border: "1px solid var(--border)",
                      fontSize: 11,
                    }}
                  >
                    <span>
                      <b>{s.label}</b> • {s.timestamp} • {s.fileCount} files ({formatSize(s.compressedBytes)})
                    </span>
                    <button
                      type="button"
                      disabled={saving}
                      onClick={() => void onRestoreSnapshot(s.id)}
                      style={{ padding: "3px 8px", fontSize: 11 }}
                    >
                      <RotateCcw size={11} /> Restore State
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}

          {activeManifest && activeManifest.revisions.length > 0 && (
            <div style={{ borderTop: "1px solid var(--border)", paddingTop: 10 }}>
              <div style={{ fontSize: 11, fontWeight: 700, color: "var(--text-dim)", marginBottom: 6 }}>
                <History size={12} style={{ verticalAlign: "middle", marginRight: 5 }} />
                CAPSULE REVISIONS ({activeManifest.revisions.length})
              </div>
              <div style={{ maxHeight: 110, overflowY: "auto", fontSize: 11, color: "var(--text-muted)" }}>
                {[...activeManifest.revisions].reverse().map((r) => (
                  <div key={r.id} style={{ padding: "3px 0", borderBottom: "1px solid var(--border)" }}>
                    <code>{r.timestamp.replace("T", " ").replace("Z", "")}</code> — <b>{r.note}</b> ({r.fileCount}{" "}
                    files, {r.pipCount} pip pkgs)
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "flex-end",
            gap: 8,
            padding: "10px 16px",
            background: "var(--bg-topbar)",
            borderTop: "1px solid var(--border)",
          }}
        >
          <button type="button" onClick={onClose}>
            Close
          </button>
          {activePath && mode === "manage" && (
            <button
              type="button"
              className="primary"
              disabled={saving}
              onClick={() =>
                void onUpdateExisting({
                  revisionNote,
                  saveSnapshotLabel: alsoSnapshot ? snapshotLabel : null,
                })
              }
            >
              <Save size={13} /> {saving ? "Saving..." : "Update Existing .pysexe"}
            </button>
          )}
          <button
            type="button"
            className={mode === "create" || !activePath ? "primary" : ""}
            disabled={saving}
            onClick={() =>
              void onCreateNew({
                name,
                revisionNote,
                saveSnapshotLabel: alsoSnapshot ? snapshotLabel : null,
              })
            }
          >
            <Package size={13} /> {saving ? "Packing..." : "Save As New .pysexe..."}
          </button>
        </div>
      </div>
    </div>
  );
}
