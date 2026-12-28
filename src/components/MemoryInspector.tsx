import { useState } from "react";
import { Cpu, KeyRound, Search } from "lucide-react";
import type { MemoryInspectResult, MemoryScanMatch, MemorySnapshot } from "../types";

interface MemoryInspectorProps {
  snapshot: MemorySnapshot | null;
  onRefresh: () => void;
  onInspectRegion: (pid: number, addressRange: string, filterQuery: string) => Promise<MemoryInspectResult>;
  onScanMemory: (pid: number, query: string) => Promise<MemoryScanMatch[]>;
}

export function MemoryInspector({
  snapshot,
  onRefresh,
  onInspectRegion,
  onScanMemory,
}: MemoryInspectorProps) {
  const [selectedPid, setSelectedPid] = useState<number | null>(null);
  const [stringFilter, setStringFilter] = useState("");
  const [inspection, setInspection] = useState<MemoryInspectResult | null>(null);
  const [scanMatches, setScanMatches] = useState<MemoryScanMatch[] | null>(null);
  const [loading, setLoading] = useState(false);

  const activePid = selectedPid ?? snapshot?.processes[0]?.pid ?? 0;

  const handleInspect = async (addressRange: string) => {
    if (!activePid) return;
    setLoading(true);
    try {
      const res = await onInspectRegion(activePid, addressRange, stringFilter);
      setInspection(res);
    } finally {
      setLoading(false);
    }
  };

  const handleGlobalScan = async (query: string) => {
    if (!activePid) return;
    setLoading(true);
    try {
      const matches = await onScanMemory(activePid, query);
      setScanMatches(matches);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="tab-content">
      <div className="card-row">
        <div className="stat-card">
          <div className="stat-label">Engine</div>
          <div className="stat-value" style={{ fontSize: 14 }}>
            {snapshot?.engine ?? "Idle"}
          </div>
        </div>
        <div className="stat-card">
          <div className="stat-label">VM / Sandbox RAM</div>
          <div className="stat-value">
            {snapshot ? `${snapshot.usedRamMb} / ${snapshot.totalRamMb} MB` : "—"}
          </div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Sandbox Process RSS</div>
          <div className="stat-value">
            {snapshot ? `${(snapshot.sandboxRssKb / 1024).toFixed(1)} MB` : "—"}
          </div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Mapped Regions</div>
          <div className="stat-value">
            {snapshot ? snapshot.regions.length : 0}
          </div>
        </div>
      </div>

      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          padding: "8px 12px",
          borderBottom: "1px solid var(--border)",
          background: "var(--bg-surface)",
          gap: 10,
          flexWrap: "wrap",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 12 }}>
          <Cpu size={14} color="var(--accent-fg)" />
          <span>PID {activePid || "—"}: inspect individual regions or scan all writable RAM</span>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
          <Search size={13} color="var(--text-muted)" />
          <input
            type="text"
            placeholder="Global RAM pattern (e.g. token, http)..."
            value={stringFilter}
            onChange={(e) => setStringFilter(e.target.value)}
            style={{ width: 210 }}
          />
          <button
            type="button"
            disabled={!activePid || loading}
            onClick={() => void handleGlobalScan(stringFilter || "__SECRETS__")}
          >
            <Search size={12} /> Scan All Heap
          </button>
          <button
            type="button"
            disabled={!activePid || loading}
            onClick={() => void handleGlobalScan("__SECRETS__")}
            title="Scan all writable heap/stack mappings for tokens, keys, passwords, and URLs"
          >
            <KeyRound size={12} /> Find Secrets
          </button>
          <button type="button" onClick={onRefresh}>
            Snapshot RAM Now
          </button>
        </div>
      </div>

      <div className="split-2">
        <div className="scroll-area" style={{ borderRight: "1px solid var(--border)" }}>
          <div className="panel-header">
            <span>Processes ({snapshot?.processes.length ?? 0})</span>
          </div>
          <table className="data-table">
            <thead>
              <tr>
                <th>PID</th>
                <th>Name</th>
                <th>RSS</th>
                <th>Command</th>
              </tr>
            </thead>
            <tbody>
              {(snapshot?.processes ?? []).map((p) => (
                <tr
                  key={p.pid}
                  onClick={() => setSelectedPid(p.pid)}
                  style={{
                    cursor: "pointer",
                    background: activePid === p.pid ? "var(--bg-selected)" : undefined,
                  }}
                >
                  <td>{p.pid}</td>
                  <td>{p.name}</td>
                  <td>{(p.rssKb / 1024).toFixed(1)} MB</td>
                  <td style={{ color: "var(--text-muted)" }}>{p.cmdline}</td>
                </tr>
              ))}
            </tbody>
          </table>

          <div className="panel-header">
            <span>Memory Regions ({snapshot?.regions.length ?? 0})</span>
          </div>
          <table className="data-table">
            <thead>
              <tr>
                <th>Address Range</th>
                <th>Perms</th>
                <th>Size</th>
                <th>Mapping</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {(snapshot?.regions ?? []).map((r) => (
                <tr key={r.addressRange}>
                  <td>{r.addressRange}</td>
                  <td>{r.permissions}</td>
                  <td>{r.sizeKb} KB</td>
                  <td>{r.pathname || "[anon]"}</td>
                  <td>
                    <button
                      type="button"
                      disabled={loading}
                      onClick={() => void handleInspect(r.addressRange)}
                      style={{ padding: "2px 8px", fontSize: 11 }}
                    >
                      Inspect
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="scroll-area" style={{ background: "var(--bg-input)" }}>
          {scanMatches !== null && (
            <div style={{ borderBottom: "1px solid var(--border)", paddingBottom: 8 }}>
              <div className="panel-header">
                <span>Global RAM Scan Matches ({scanMatches.length})</span>
                <button
                  type="button"
                  onClick={() => setScanMatches(null)}
                  style={{ padding: "2px 8px", fontSize: 11 }}
                >
                  Clear
                </button>
              </div>
              {scanMatches.length === 0 ? (
                <div style={{ padding: "8px 12px", fontSize: 12, color: "var(--text-dim)" }}>
                  No matching secrets or strings found across writable mappings.
                </div>
              ) : (
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Region</th>
                      <th>Match Preview</th>
                      <th></th>
                    </tr>
                  </thead>
                  <tbody>
                    {scanMatches.map((m, idx) => (
                      <tr key={idx}>
                        <td style={{ fontSize: 11 }}>
                          <code>{m.addressRange}</code>
                        </td>
                        <td style={{ fontSize: 11, color: "var(--warn-fg)", wordBreak: "break-all" }}>
                          {m.preview}
                        </td>
                        <td>
                          <button
                            type="button"
                            onClick={() => void handleInspect(m.addressRange)}
                            style={{ padding: "2px 6px", fontSize: 10 }}
                          >
                            Hex
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          )}

          <div className="panel-header">
            <span>
              RAM Region Dump{" "}
              {inspection ? `(PID ${inspection.pid} • ${inspection.addressRange} • ${inspection.bytesRead} B)` : ""}
            </span>
          </div>
          {inspection ? (
            <div style={{ padding: 12 }}>
              <div style={{ fontSize: 11, fontWeight: 700, color: "var(--text-muted)", marginBottom: 4 }}>
                Extracted Strings ({inspection.strings.length})
              </div>
              <pre className="mono-box" style={{ background: "var(--bg-surface)", border: "1px solid var(--border)", borderRadius: 6, marginBottom: 12 }}>
                {inspection.strings.length > 0
                  ? inspection.strings.join("\n")
                  : "(no matching printable strings in sampled window)"}
              </pre>
              <div style={{ fontSize: 11, fontWeight: 700, color: "var(--text-muted)", marginBottom: 4 }}>
                Hex + ASCII Dump
              </div>
              <pre className="mono-box" style={{ background: "var(--bg-surface)", border: "1px solid var(--border)", borderRadius: 6 }}>
                {inspection.hexDump}
              </pre>
            </div>
          ) : (
            <div style={{ padding: 16, fontSize: 12, color: "var(--text-dim)" }}>
              Click <b>Inspect</b> on any region or click <b>Find Secrets</b> / <b>Scan All Heap</b> above to search live process memory.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
