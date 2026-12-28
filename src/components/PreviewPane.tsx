import { useEffect, useRef, useState } from "react";
import RFB from "@novnc/novnc";
import {
  AppWindow,
  Camera,
  Clipboard,
  Globe,
  LayoutGrid,
  Layers,
  Monitor,
  RefreshCw,
  X,
} from "lucide-react";
import type { GuiWindowInfo } from "../types";

interface PreviewPaneProps {
  webUiPorts: number[];
  vncWsPort: number | null;
  guiWindows: GuiWindowInfo[];
  capturedWindows: Record<string, number>;
  running: boolean;
  phase: string;
  phaseDetail: string;
  onCaptureWindow: (winId: string) => Promise<void>;
  onCloseCapturedWindow: (winId: string) => void;
  onFocusWindow: (winId: string) => Promise<void>;
  onSaveScreenshot: (pngBase64: string) => Promise<void>;
}

function VncSurface({
  wsPort,
  titleLabel,
  onSaveScreenshot,
}: {
  wsPort: number;
  titleLabel: string;
  onSaveScreenshot: (pngBase64: string) => Promise<void>;
}) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const rfbRef = useRef<RFB | null>(null);
  const [vncState, setVncState] = useState<"idle" | "connecting" | "connected" | "disconnected">("idle");
  const [vncReason, setVncReason] = useState<string>("");
  const [retryToken, setRetryToken] = useState<number>(0);

  useEffect(() => {
    if (!wsPort || !containerRef.current) {
      setVncState("idle");
      return;
    }
    const target = containerRef.current;
    target.innerHTML = "";
    setVncState("connecting");
    setVncReason("");

    const rfb = new RFB(target, `ws://127.0.0.1:${wsPort}`);
    rfb.scaleViewport = true;
    rfb.resizeSession = false;
    rfb.background = "#020617";
    rfbRef.current = rfb;

    rfb.addEventListener("connect", () => {
      setVncState("connected");
      setVncReason("");
    });
    rfb.addEventListener("disconnect", (e: Event) => {
      const detail = (e as CustomEvent<{ clean?: boolean }>).detail;
      setVncState("disconnected");
      setVncReason(detail?.clean ? "Display closed" : "Failed to connect or display stream dropped");
    });
    rfb.addEventListener("securityfailure", () => {
      setVncState("disconnected");
      setVncReason("VNC security handshake failed");
    });

    return () => {
      rfbRef.current = null;
      rfb.disconnect();
    };
  }, [wsPort, retryToken]);

  useEffect(() => {
    if (!wsPort || vncState === "connected" || retryToken >= 6) {
      return;
    }
    const timer = window.setTimeout(() => {
      setRetryToken((t) => t + 1);
    }, 1500);
    return () => clearTimeout(timer);
  }, [wsPort, vncState, retryToken]);

  const handleScreenshot = async () => {
    const canvas = containerRef.current?.querySelector("canvas");
    if (!canvas) return;
    const dataUrl = canvas.toDataURL("image/png");
    const b64 = dataUrl.split(",", 2)[1];
    if (b64) await onSaveScreenshot(b64);
  };

  const handlePasteClipboard = async () => {
    const rfb = rfbRef.current as (RFB & { clipboardPasteFrom?: (text: string) => void }) | null;
    if (!rfb?.clipboardPasteFrom) return;
    try {
      const txt = await navigator.clipboard.readText();
      if (txt) {
        rfb.clipboardPasteFrom(txt);
      }
    } catch {
      const fallback = window.prompt("Paste text to send to sandbox X11 clipboard:");
      if (fallback) rfb.clipboardPasteFrom(fallback);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0, border: "1px solid var(--border)" }}>
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          padding: "4px 10px",
          background: "var(--bg-surface)",
          borderBottom: "1px solid var(--border)",
          fontSize: 11,
          gap: 6,
        }}
      >
        <span className={`badge ${vncState === "connected" ? "badge-ok" : vncState === "disconnected" ? "badge-danger" : "badge-warn"}`}>
          {titleLabel}:{" "}
          {vncState === "connected"
            ? `CONNECTED (:${wsPort})`
            : vncState === "disconnected"
              ? `DISCONNECTED${vncReason ? `: ${vncReason}` : ""}`
              : `CONNECTING (:${wsPort})...`}
        </span>
        <div style={{ display: "flex", gap: 4 }}>
          <button
            type="button"
            disabled={vncState !== "connected"}
            onClick={() => void handlePasteClipboard()}
            style={{ padding: "2px 7px", fontSize: 11 }}
            title="Sync host clipboard text into sandbox X11 clipboard"
          >
            <Clipboard size={11} /> Sync Clip
          </button>
          <button
            type="button"
            disabled={vncState !== "connected"}
            onClick={() => void handleScreenshot()}
            style={{ padding: "2px 7px", fontSize: 11 }}
            title="Save PNG screenshot of this live canvas"
          >
            <Camera size={11} /> PNG
          </button>
          <button
            type="button"
            onClick={() => setRetryToken((t) => t + 1)}
            style={{ padding: "2px 7px", fontSize: 11 }}
          >
            <RefreshCw size={11} />
          </button>
        </div>
      </div>
      <div
        ref={containerRef}
        style={{ flex: 1, minHeight: 0, width: "100%", height: "100%", background: "#020617" }}
      />
    </div>
  );
}

export function PreviewPane({
  webUiPorts,
  vncWsPort,
  guiWindows,
  capturedWindows,
  running,
  phase,
  phaseDetail,
  onCaptureWindow,
  onCloseCapturedWindow,
  onFocusWindow,
  onSaveScreenshot,
}: PreviewPaneProps) {
  const [activeView, setActiveView] = useState<string>("desktop");
  const [capturingId, setCapturingId] = useState<string | null>(null);

  useEffect(() => {
    if (webUiPorts.length > 0 && activeView === "desktop" && !vncWsPort) {
      setActiveView(`web:${webUiPorts[0]}`);
    }
  }, [webUiPorts, activeView, vncWsPort]);

  const capturedEntries = Object.entries(capturedWindows);

  const handleCaptureClick = async (winId: string) => {
    setCapturingId(winId);
    try {
      await onCaptureWindow(winId);
      setActiveView(`win:${winId}`);
    } finally {
      setCapturingId(null);
    }
  };

  if (webUiPorts.length === 0 && !vncWsPort) {
    return (
      <div
        className="tab-content"
        style={{ alignItems: "center", justifyContent: "center", color: "var(--text-dim)", padding: 24, textAlign: "center" }}
      >
        <Monitor size={36} style={{ marginBottom: 10, opacity: 0.6 }} />
        <div style={{ fontSize: 14, fontWeight: 600, color: "var(--text-primary)" }}>
          {running ? phaseDetail || "Waiting for Python UI (Web port or Desktop window)..." : "No Active Python UI"}
        </div>
        <div style={{ fontSize: 12, maxWidth: 460, marginTop: 6 }}>
          When your test Python app starts one or more Web UIs (Flask, FastAPI, Streamlit, Gradio) or Desktop GUI windows (Tkinter, CustomTkinter, PyQt, Pygame), each can be captured in its own tab or tiled side-by-side here.
        </div>
      </div>
    );
  }

  const activeWebPort = activeView.startsWith("web:") ? Number(activeView.slice(4)) : null;
  const activeWinId = activeView.startsWith("win:") ? activeView.slice(4) : null;
  const activeWinWsPort = activeWinId ? capturedWindows[activeWinId] : undefined;

  return (
    <div className="tab-content" style={{ background: "#020617" }}>
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 8,
          padding: "6px 10px",
          background: "var(--bg-surface)",
          borderBottom: "1px solid var(--border)",
          flexWrap: "wrap",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
          {(webUiPorts.length + capturedEntries.length + (vncWsPort ? 1 : 0)) > 1 && (
            <button
              type="button"
              className={activeView === "grid" ? "primary" : ""}
              onClick={() => setActiveView("grid")}
              style={{ padding: "4px 10px", fontSize: 11 }}
              title="Tile all active Web UIs & captured GUI windows side-by-side"
            >
              <LayoutGrid size={12} /> Grid Split
            </button>
          )}

          {vncWsPort && (
            <button
              type="button"
              className={activeView === "desktop" ? "primary" : ""}
              onClick={() => setActiveView("desktop")}
              style={{ padding: "4px 10px", fontSize: 11 }}
            >
              <Monitor size={12} /> All Desktop (:99)
            </button>
          )}

          {webUiPorts.map((wp) => (
            <button
              key={wp}
              type="button"
              className={activeView === `web:${wp}` ? "primary" : ""}
              onClick={() => setActiveView(`web:${wp}`)}
              style={{ padding: "4px 10px", fontSize: 11 }}
            >
              <Globe size={12} /> Web :{wp}
            </button>
          ))}

          {capturedEntries.map(([wid]) => {
            const winMeta = guiWindows.find((w) => w.winId === wid);
            return (
              <div
                key={wid}
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  borderRadius: 6,
                  overflow: "hidden",
                  border: `1px solid ${activeView === `win:${wid}` ? "var(--accent-border)" : "var(--border-strong)"}`,
                  background: activeView === `win:${wid}` ? "var(--accent)" : "var(--btn-bg)",
                }}
              >
                <button
                  type="button"
                  onClick={() => setActiveView(`win:${wid}`)}
                  style={{ border: "none", background: "transparent", padding: "4px 8px", fontSize: 11 }}
                >
                  <AppWindow size={11} /> {winMeta?.title || wid}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    onCloseCapturedWindow(wid);
                    if (activeView === `win:${wid}`) setActiveView("desktop");
                  }}
                  style={{ border: "none", background: "transparent", padding: "4px 6px", fontSize: 11 }}
                  title="Close window capture tab"
                >
                  <X size={11} />
                </button>
              </div>
            );
          })}
        </div>

        {guiWindows.length > 0 && (
          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
            <span style={{ fontSize: 11, color: "var(--text-muted)", display: "inline-flex", alignItems: "center", gap: 4 }}>
              <Layers size={11} /> Windows ({guiWindows.length}):
            </span>
            {guiWindows.map((w) => (
              <div
                key={w.winId}
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: 4,
                  background: "var(--bg-sidebar)",
                  border: "1px solid var(--border-strong)",
                  borderRadius: 6,
                  padding: "2px 6px",
                  fontSize: 11,
                }}
              >
                <span
                  style={{ maxWidth: 130, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                  title={`${w.title} (${w.width}x${w.height}) [${w.winId}]`}
                >
                  {w.title}
                </span>
                <button
                  type="button"
                  onClick={() => {
                    setActiveView("desktop");
                    void onFocusWindow(w.winId);
                  }}
                  style={{ padding: "1px 6px", fontSize: 10 }}
                  title="Raise / focus window inside All Desktop (:99)"
                >
                  Focus
                </button>
                <button
                  type="button"
                  disabled={capturingId === w.winId}
                  onClick={() => void handleCaptureClick(w.winId)}
                  style={{ padding: "1px 6px", fontSize: 10 }}
                  title="Capture this window into its own dedicated interactive tab"
                >
                  {capturingId === w.winId ? "..." : capturedWindows[w.winId] ? "View Tab" : "+ Tab"}
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {phase === "failed" && (
        <div
          style={{
            background: "#450a0a",
            color: "#fecaca",
            padding: "8px 12px",
            fontSize: 12,
            borderBottom: "1px solid #7f1d1d",
          }}
        >
          Python app failed ({phaseDetail}). Check the <b>Console</b> tab for error details.
        </div>
      )}

      {activeView === "grid" ? (
        <div
          style={{
            flex: 1,
            minHeight: 0,
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(420px, 1fr))",
            gap: 8,
            padding: 8,
            overflow: "auto",
          }}
        >
          {webUiPorts.map((wp) => (
            <div key={`grid-web-${wp}`} style={{ display: "flex", flexDirection: "column", minHeight: 340, border: "1px solid #1e293b" }}>
              <div className="panel-header">
                <span>Web UI : {wp}</span>
              </div>
              <iframe
                title={`PySand Grid Web :${wp}`}
                src={`http://127.0.0.1:${wp}`}
                style={{ flex: 1, border: "none", width: "100%", height: "100%", background: "#ffffff" }}
                sandbox="allow-scripts allow-forms allow-same-origin"
              />
            </div>
          ))}
          {capturedEntries.map(([wid, port]) => {
            const winMeta = guiWindows.find((w) => w.winId === wid);
            return (
              <div key={`grid-win-${wid}`} style={{ display: "flex", flexDirection: "column", minHeight: 340 }}>
                <VncSurface
                  wsPort={port}
                  titleLabel={winMeta?.title || wid}
                  onSaveScreenshot={onSaveScreenshot}
                />
              </div>
            );
          })}
          {vncWsPort && capturedEntries.length === 0 && (
            <div style={{ display: "flex", flexDirection: "column", minHeight: 340 }}>
              <VncSurface
                wsPort={vncWsPort}
                titleLabel="Desktop (:99)"
                onSaveScreenshot={onSaveScreenshot}
              />
            </div>
          )}
        </div>
      ) : activeWebPort ? (
        <iframe
          key={activeWebPort}
          title={`PySand Web UI :${activeWebPort}`}
          src={`http://127.0.0.1:${activeWebPort}`}
          style={{ flex: 1, border: "none", width: "100%", height: "100%", background: "#ffffff" }}
          sandbox="allow-scripts allow-forms allow-same-origin"
        />
      ) : activeWinWsPort ? (
        <VncSurface
          key={`win:${activeWinId}:${activeWinWsPort}`}
          wsPort={activeWinWsPort}
          titleLabel={guiWindows.find((w) => w.winId === activeWinId)?.title || activeWinId || "Window"}
          onSaveScreenshot={onSaveScreenshot}
        />
      ) : vncWsPort ? (
        <VncSurface
          key={`desktop:${vncWsPort}`}
          wsPort={vncWsPort}
          titleLabel="Desktop (:99)"
          onSaveScreenshot={onSaveScreenshot}
        />
      ) : null}
    </div>
  );
}
