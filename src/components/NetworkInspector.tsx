import { useMemo, useState } from "react";
import { Download, Globe, ShieldAlert, ShieldCheck } from "lucide-react";
import type { HttpTrafficEvent, PacketEvent } from "../types";

interface NetworkInspectorProps {
  packets: PacketEvent[];
  httpEvents: HttpTrafficEvent[];
  networkActive: boolean;
  onExportPcap: () => void;
}

export function NetworkInspector({
  packets,
  httpEvents,
  networkActive,
  onExportPcap,
}: NetworkInspectorProps) {
  const [subTab, setSubTab] = useState<"packets" | "domains">("packets");
  const [filter, setFilter] = useState("");
  const [selected, setSelected] = useState<PacketEvent | null>(null);

  const filtered = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return packets;
    return packets.filter(
      (p) =>
        p.protocol.toLowerCase().includes(q) ||
        p.src.toLowerCase().includes(q) ||
        p.dst.toLowerCase().includes(q) ||
        (p.domain ?? "").toLowerCase().includes(q) ||
        (p.url ?? "").toLowerCase().includes(q) ||
        p.asciiPreview.toLowerCase().includes(q) ||
        p.action.toLowerCase().includes(q),
    );
  }, [packets, filter]);

  const domainRows = useMemo(() => {
    const rows: {
      timestamp: string;
      kind: string;
      domainOrUrl: string;
      status: string;
      detail: string;
    }[] = [];
    const seen = new Set<string>();
    for (const p of packets) {
      if (p.domain || p.url) {
        const label = p.url || p.domain || "";
        const key = `${p.protocol}:${label}`;
        if (!seen.has(key)) {
          seen.add(key);
          rows.push({
            timestamp: p.timestamp,
            kind: p.protocol,
            domainOrUrl: label,
            status: p.dst,
            detail: p.url ? `${p.src} -> ${p.dst}` : `Query / SNI (${p.bytes} B)`,
          });
        }
      }
    }
    return rows;
  }, [packets]);

  const blockedCount = packets.filter((p) => p.action === "BLOCKED").length;
  const totalBytes = packets.reduce((acc, p) => acc + p.bytes, 0);

  return (
    <div className="tab-content">
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          padding: "10px 12px",
          borderBottom: "1px solid var(--border)",
          background: "var(--bg-surface)",
          gap: 10,
          flexWrap: "wrap",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <span className={`badge ${networkActive ? "badge-warn" : "badge-ok"}`}>
            {networkActive ? "NIC Active (Monitored)" : "NIC Detached / Air-Gapped"}
          </span>
          <button
            type="button"
            className={subTab === "packets" ? "primary" : ""}
            onClick={() => setSubTab("packets")}
            style={{ padding: "3px 9px", fontSize: 11 }}
          >
            Raw Packets ({packets.length})
          </button>
          <button
            type="button"
            className={subTab === "domains" ? "primary" : ""}
            onClick={() => setSubTab("domains")}
            style={{ padding: "3px 9px", fontSize: 11 }}
          >
            <Globe size={11} /> Domains & HTTP/S ({domainRows.length} / {httpEvents.length})
          </button>
          <span className="badge">{(totalBytes / 1024).toFixed(1)} KB</span>
          {blockedCount > 0 && <span className="badge badge-danger">{blockedCount} blocked</span>}
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <input
            type="text"
            placeholder="Filter IP, domain, protocol..."
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            style={{ width: 220 }}
          />
          <button type="button" onClick={onExportPcap} disabled={packets.length === 0}>
            <Download size={13} /> Export .pcap
          </button>
        </div>
      </div>

      {subTab === "packets" ? (
        <div className="split-2">
          <div className="scroll-area" style={{ borderRight: "1px solid var(--border)" }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Dir</th>
                  <th>Proto</th>
                  <th>Source → Destination / Host</th>
                  <th>Size</th>
                  <th>Policy</th>
                </tr>
              </thead>
              <tbody>
                {filtered.length === 0 ? (
                  <tr>
                    <td colSpan={6} style={{ color: "var(--text-dim)", padding: 16 }}>
                      No packets captured. In Strict Offline mode, all outbound network access is blocked.
                    </td>
                  </tr>
                ) : (
                  filtered.map((pkt) => (
                    <tr
                      key={pkt.id}
                      onClick={() => setSelected(pkt)}
                      style={{
                        cursor: "pointer",
                        background: selected?.id === pkt.id ? "var(--bg-selected)" : undefined,
                      }}
                    >
                      <td>{pkt.timestamp}</td>
                      <td>{pkt.direction}</td>
                      <td>{pkt.protocol}</td>
                      <td>
                        <div>{pkt.src} → {pkt.dst}</div>
                        {(pkt.url || pkt.domain) && (
                          <div style={{ fontSize: 10, color: "var(--accent-fg)" }}>{pkt.url ?? pkt.domain}</div>
                        )}
                      </td>
                      <td>{pkt.bytes} B</td>
                      <td>
                        {pkt.action === "ALLOWED" ? (
                          <span className="badge badge-info">
                            <ShieldCheck size={10} /> ALLOW
                          </span>
                        ) : (
                          <span className="badge badge-danger">
                            <ShieldAlert size={10} /> BLOCK
                          </span>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          <div className="scroll-area" style={{ background: "var(--bg-input)" }}>
            <div className="panel-header">
              <span>Packet Payload &amp; Hex Inspector</span>
            </div>
            {selected ? (
              <div style={{ padding: 12 }}>
                <div style={{ fontSize: 12, marginBottom: 10, color: "var(--text-muted)" }}>
                  Packet #{selected.id} • {selected.direction} • {selected.protocol} • {selected.src} →{" "}
                  {selected.dst} ({selected.bytes} bytes)
                  {(selected.url || selected.domain) && (
                    <div style={{ color: "var(--accent-fg)", marginTop: 4 }}>
                      Target: {selected.url ?? selected.domain}
                    </div>
                  )}
                </div>
                <div style={{ fontSize: 11, fontWeight: 700, color: "var(--text-muted)", marginBottom: 4 }}>
                  ASCII Preview
                </div>
                <pre className="mono-box" style={{ background: "var(--bg-surface)", border: "1px solid var(--border)", borderRadius: 6, marginBottom: 12 }}>
                  {selected.asciiPreview || "(empty / encrypted payload)"}
                </pre>
                <div style={{ fontSize: 11, fontWeight: 700, color: "var(--text-muted)", marginBottom: 4 }}>
                  Hex Dump
                </div>
                <pre className="mono-box" style={{ background: "var(--bg-surface)", border: "1px solid var(--border)", borderRadius: 6 }}>
                  {selected.hexPreview}
                </pre>
              </div>
            ) : (
              <div style={{ padding: 16, fontSize: 12, color: "var(--text-dim)" }}>
                Select any captured packet on the left to inspect its raw hex bytes and decoded ASCII payload.
              </div>
            )}
          </div>
        </div>
      ) : (
        <div className="scroll-area">
          <div className="panel-header">
            <span>Decoded HTTP / HTTPS Requests (MITM Proxy when enabled)</span>
          </div>
          <table className="data-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Method</th>
                <th>URL</th>
                <th>Status</th>
                <th>Headers / Payload Preview</th>
              </tr>
            </thead>
            <tbody>
              {httpEvents.length === 0 ? (
                <tr>
                  <td colSpan={5} style={{ padding: 14, color: "var(--text-dim)" }}>
                    No decrypted HTTP/HTTPS transactions recorded yet. Enable "HTTPS Decrypt (MITM)" in Args &amp; Limits before running to inspect TLS bodies.
                  </td>
                </tr>
              ) : (
                httpEvents.map((h, i) => (
                  <tr key={i}>
                    <td>{h.timestamp}</td>
                    <td>
                      <span className="badge badge-info">
                        {h.scheme.toUpperCase()} {h.method}
                      </span>
                    </td>
                    <td style={{ color: "var(--accent-fg)", wordBreak: "break-all" }}>{h.url}</td>
                    <td>{h.statusCode ?? "—"}</td>
                    <td style={{ color: "var(--text-muted)", fontSize: 11 }}>{h.detail}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>

          <div className="panel-header" style={{ marginTop: 12 }}>
            <span>Unique DNS Queries &amp; TLS SNI Hostnames</span>
          </div>
          <table className="data-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Protocol</th>
                <th>Domain / URL</th>
                <th>Endpoint</th>
                <th>Detail</th>
              </tr>
            </thead>
            <tbody>
              {domainRows.length === 0 ? (
                <tr>
                  <td colSpan={5} style={{ padding: 14, color: "var(--text-dim)" }}>
                    No DNS hostnames or TLS SNI handshakes observed yet.
                  </td>
                </tr>
              ) : (
                domainRows.map((d, i) => (
                  <tr key={i}>
                    <td>{d.timestamp}</td>
                    <td>{d.kind}</td>
                    <td style={{ color: "var(--accent-fg)" }}>{d.domainOrUrl}</td>
                    <td>{d.status}</td>
                    <td style={{ color: "var(--text-muted)" }}>{d.detail}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
