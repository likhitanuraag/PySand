import { Cpu, Gauge, RefreshCw, Server, Zap } from "lucide-react";
import type { ComputeMetrics, SystemCapabilities } from "../types";

interface MetricsPaneProps {
  capabilities: SystemCapabilities | null;
  history: ComputeMetrics[];
  running: boolean;
  onRefresh: () => void;
}

function Sparkline({
  values,
  max,
  color,
  label,
}: {
  values: number[];
  max: number;
  color: string;
  label: string;
}) {
  const width = 320;
  const height = 74;
  const safeMax = max > 0 ? max : 100;
  const points =
    values.length === 0
      ? `0,${height} ${width},${height}`
      : values
          .map((v, i) => {
            const x = values.length === 1 ? width : (i / (values.length - 1)) * width;
            const clamped = Math.max(0, Math.min(safeMax, v));
            const y = height - (clamped / safeMax) * (height - 10) - 4;
            return `${x.toFixed(1)},${y.toFixed(1)}`;
          })
          .join(" ");

  const latest = values.length > 0 ? values[values.length - 1] : 0;

  return (
    <div className="stat-card" style={{ display: "flex", flexDirection: "column", gap: 6 }}>
      <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12 }}>
        <span style={{ color: "var(--text-muted)", fontWeight: 600 }}>{label}</span>
        <span style={{ fontWeight: 700, color: "var(--text-strong)" }}>{latest.toFixed(1)}</span>
      </div>
      <svg viewBox={`0 0 ${width} ${height}`} style={{ width: "100%", height: 74, background: "var(--bg-input)", border: "1px solid var(--border)", borderRadius: 6 }}>
        <polyline fill="none" stroke={color} strokeWidth="2.2" points={points} />
      </svg>
    </div>
  );
}

export function MetricsPane({ capabilities, history, running, onRefresh }: MetricsPaneProps) {
  const latest = history.length > 0 ? history[history.length - 1] : null;
  const cpuSeries = history.map((m) => m.cpuPercent);
  const ramSeries = history.map((m) => m.ramUsedMb);
  const gpuSeries = history.map((m) => m.gpu?.utilizationPercent ?? 0);

  return (
    <div className="tab-content" style={{ overflow: "auto" }}>
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          padding: "10px 14px",
          borderBottom: "1px solid var(--border)",
          background: "var(--bg-surface)",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <Gauge size={16} color="var(--accent-fg)" />
          <span style={{ fontSize: 13, fontWeight: 700, color: "var(--text-strong)" }}>
            Compute Capabilities &amp; Live CPU / GPU Telemetry
          </span>
          {capabilities && (
            <span className={`badge ${capabilities.gpuSupported ? "badge-ok" : "badge-info"}`}>
              {capabilities.computeLabel}
            </span>
          )}
        </div>
        <button type="button" onClick={onRefresh}>
          <RefreshCw size={12} /> Refresh Metrics
        </button>
      </div>

      {capabilities && (
        <div style={{ padding: 12, borderBottom: "1px solid var(--border)", background: "var(--bg-sidebar)" }}>
          <div style={{ fontSize: 12, marginBottom: 8, color: "var(--text-primary)" }}>
            {capabilities.gpuReason}
          </div>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <span className="badge">
              OS: {capabilities.hostOs}/{capabilities.hostArch}
            </span>
            <span className="badge">Host CPU Cores: {capabilities.cpuCores}</span>
            <span className="badge">
              Host GPU: {capabilities.hostGpuName ?? "None detected"}
            </span>
            <span className={`badge ${capabilities.qemuAvailable && capabilities.vmImageReady ? "badge-ok" : "badge-warn"}`}>
              QEMU VM: {capabilities.qemuAvailable && capabilities.vmImageReady ? "Ready" : "Unavailable"}
            </span>
            <span className={`badge ${capabilities.dockerRunning ? "badge-ok" : "badge-warn"}`}>
              Docker Daemon: {capabilities.dockerRunning ? "Running" : capabilities.dockerInstalled ? "Installed (Stopped)" : "Not Installed"}
            </span>
            <span className={`badge ${capabilities.dockerGpuRuntime ? "badge-ok" : ""}`}>
              Docker GPU Passthrough: {capabilities.dockerGpuRuntime ? "Supported (--gpus all)" : "Not Available"}
            </span>
          </div>
        </div>
      )}

      <div className="card-row">
        <div className="stat-card">
          <div className="stat-label" style={{ display: "flex", alignItems: "center", gap: 5 }}>
            <Cpu size={12} /> Sandbox CPU Usage
          </div>
          <div className="stat-value">
            {running && latest ? `${latest.cpuPercent.toFixed(1)}%` : "0.0%"}
          </div>
        </div>

        <div className="stat-card">
          <div className="stat-label" style={{ display: "flex", alignItems: "center", gap: 5 }}>
            <Server size={12} /> Sandbox RAM Usage
          </div>
          <div className="stat-value">
            {running && latest ? `${latest.ramUsedMb} / ${latest.ramTotalMb} MB` : "Idle"}
          </div>
        </div>

        <div className="stat-card">
          <div className="stat-label">Active Processes</div>
          <div className="stat-value">{running && latest ? latest.processCount : 0}</div>
        </div>

        <div className="stat-card">
          <div className="stat-label" style={{ display: "flex", alignItems: "center", gap: 5 }}>
            <Zap size={12} /> Sandbox GPU Status
          </div>
          <div className="stat-value" style={{ fontSize: 14 }}>
            {latest?.gpu?.available
              ? `${latest.gpu.utilizationPercent.toFixed(0)}% (${latest.gpu.vramUsedMb}/${latest.gpu.vramTotalMb} MB)`
              : capabilities?.gpuSupported
                ? "Ready (Idle)"
                : "CPU Only"}
          </div>
        </div>
      </div>

      <div
        style={{
          display: "grid",
          gridTemplateColumns: capabilities?.gpuSupported || latest?.gpu?.available ? "repeat(3, 1fr)" : "repeat(2, 1fr)",
          gap: 12,
          padding: 12,
        }}
      >
        <Sparkline values={cpuSeries} max={100} color="#38bdf8" label="CPU Utilization (%)" />
        <Sparkline
          values={ramSeries}
          max={Math.max(512, latest?.ramTotalMb ?? 512)}
          color="#34d399"
          label="RAM Usage (MB)"
        />
        {(capabilities?.gpuSupported || latest?.gpu?.available) && (
          <Sparkline values={gpuSeries} max={100} color="#f59e0b" label="GPU Utilization (%)" />
        )}
      </div>

      {latest?.gpu && (
        <div style={{ padding: "0 12px 12px" }}>
          <div className="stat-card">
            <div style={{ fontSize: 12, fontWeight: 700, marginBottom: 6 }}>
              Attached Sandbox GPU: {latest.gpu.name}
            </div>
            <div style={{ fontSize: 12, color: "var(--text-muted)", display: "flex", gap: 16 }}>
              <span>Utilization: {latest.gpu.utilizationPercent.toFixed(1)}%</span>
              <span>
                VRAM: {latest.gpu.vramUsedMb} / {latest.gpu.vramTotalMb} MB
              </span>
              {latest.gpu.temperatureC !== null && <span>Temp: {latest.gpu.temperatureC}°C</span>}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
