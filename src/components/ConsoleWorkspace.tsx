import { useEffect, useRef } from "react";
import { Terminal as XTerm } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";
import { Plus, Send, Terminal, Trash2, X } from "lucide-react";
import type { ConsoleLine } from "../types";

export interface SandboxTerminalTab {
  termId: string;
  title: string;
  output: string;
  closed: boolean;
}

interface ConsoleWorkspaceProps {
  consoleLines: ConsoleLine[];
  running: boolean;
  hasActiveSession: boolean;
  consoleCmdMode: "shell" | "stdin";
  setConsoleCmdMode: (mode: "shell" | "stdin") => void;
  stdinInput: string;
  setStdinInput: (v: string) => void;
  onSendConsoleCommand: () => void;
  terminals: SandboxTerminalTab[];
  activeTermTab: string; // "main" | termId
  setActiveTermTab: (id: string) => void;
  openingTerminal: boolean;
  onClearConsole: () => void;
  onOpenTerminal: () => void;
  onSendTerminalInput: (termId: string, data: string) => void;
  onResizeTerminal: (termId: string, rows: number, cols: number) => void;
  onClearTerminal: (termId: string) => void;
  onCloseTerminal: (termId: string) => void;
  onJumpToLocation?: (path: string, line: number) => void;
  xtermTheme?: {
    background: string;
    foreground: string;
    cursor: string;
    selectionBackground: string;
  };
}

function XTermSurface({
  termId,
  output,
  closed,
  xtermTheme,
  onData,
  onResize,
}: {
  termId: string;
  output: string;
  closed: boolean;
  xtermTheme?: {
    background: string;
    foreground: string;
    cursor: string;
    selectionBackground: string;
  };
  onData: (data: string) => void;
  onResize: (rows: number, cols: number) => void;
}) {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<XTerm | null>(null);
  const writtenLenRef = useRef<number>(0);
  const onDataRef = useRef(onData);
  onDataRef.current = onData;
  const onResizeRef = useRef(onResize);
  onResizeRef.current = onResize;

  useEffect(() => {
    const el = hostRef.current;
    if (!el) return;

    const term = new XTerm({
      cursorBlink: !closed,
      fontSize: 12,
      fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace",
      theme: xtermTheme ?? {
        background: "#020617",
        foreground: "#e2e8f0",
        cursor: "#38bdf8",
        selectionBackground: "#1e3a8a",
      },
      scrollback: 4000,
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(el);
    fit.fit();
    writtenLenRef.current = 0;

    if (output.length > 0) {
      term.write(output);
      writtenLenRef.current = output.length;
    }

    const dispData = term.onData((data) => {
      onDataRef.current(data);
    });
    const dispResize = term.onResize(({ rows, cols }) => {
      onResizeRef.current(rows, cols);
    });
    onResizeRef.current(term.rows, term.cols);

    const ro = new ResizeObserver(() => {
      try {
        fit.fit();
      } catch {
        // Ignore transient resize errors
      }
    });
    ro.observe(el);
    termRef.current = term;
    term.focus();

    return () => {
      ro.disconnect();
      dispData.dispose();
      dispResize.dispose();
      term.dispose();
      termRef.current = null;
      writtenLenRef.current = 0;
    };
  }, [termId, closed]);

  useEffect(() => {
    if (termRef.current && xtermTheme) {
      termRef.current.options.theme = xtermTheme;
    }
  }, [xtermTheme]);

  useEffect(() => {
    const term = termRef.current;
    if (!term) return;
    if (output.length < writtenLenRef.current) {
      term.clear();
      writtenLenRef.current = 0;
    }
    if (output.length > writtenLenRef.current) {
      const chunk = output.slice(writtenLenRef.current);
      term.write(chunk);
      writtenLenRef.current = output.length;
    }
  }, [output]);

  return (
    <div
      ref={hostRef}
      style={{
        flex: 1,
        minHeight: 0,
        width: "100%",
        height: "100%",
        padding: 6,
        background: "#020617",
      }}
    />
  );
}

export function ConsoleWorkspace({
  consoleLines,
  running,
  hasActiveSession,
  consoleCmdMode,
  setConsoleCmdMode,
  stdinInput,
  setStdinInput,
  onSendConsoleCommand,
  terminals,
  activeTermTab,
  setActiveTermTab,
  openingTerminal,
  onClearConsole,
  onOpenTerminal,
  onSendTerminalInput,
  onResizeTerminal,
  onClearTerminal,
  onCloseTerminal,
  onJumpToLocation,
  xtermTheme,
}: ConsoleWorkspaceProps) {
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const currentTerminal = terminals.find((t) => t.termId === activeTermTab);

  useEffect(() => {
    if (activeTermTab === "main" && scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [consoleLines.length, activeTermTab]);

  return (
    <div style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0 }}>
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 6,
          padding: "6px 10px",
          background: "var(--bg-surface)",
          borderBottom: "1px solid var(--border)",
          overflowX: "auto",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
          <button
            type="button"
            className={activeTermTab === "main" ? "primary" : ""}
            onClick={() => setActiveTermTab("main")}
            style={{ padding: "4px 10px", fontSize: 11 }}
          >
            <Terminal size={12} /> Main Script ({consoleLines.length})
          </button>

          {terminals.map((t) => (
            <div
              key={t.termId}
              style={{
                display: "inline-flex",
                alignItems: "center",
                borderRadius: 6,
                overflow: "hidden",
                border: `1px solid ${activeTermTab === t.termId ? "var(--accent-border)" : "var(--border-strong)"}`,
                background: activeTermTab === t.termId ? "var(--accent)" : "var(--btn-bg)",
              }}
            >
              <button
                type="button"
                onClick={() => setActiveTermTab(t.termId)}
                style={{
                  border: "none",
                  background: "transparent",
                  padding: "4px 8px",
                  fontSize: 11,
                }}
              >
                {t.title}
                {t.closed ? " (closed)" : ""}
              </button>
              <button
                type="button"
                onClick={() => onCloseTerminal(t.termId)}
                style={{
                  border: "none",
                  background: "transparent",
                  padding: "4px 6px",
                  fontSize: 11,
                }}
                title="Close terminal PTY"
              >
                <X size={11} />
              </button>
            </div>
          ))}
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0 }}>
          {activeTermTab === "main" ? (
            <button
              type="button"
              onClick={onClearConsole}
              disabled={consoleLines.length === 0}
              style={{ padding: "4px 10px", fontSize: 11 }}
              title="Clear Main Script console output"
            >
              <Trash2 size={12} /> Clear Console
            </button>
          ) : currentTerminal ? (
            <>
              <button
                type="button"
                disabled={currentTerminal.closed}
                onClick={() => onSendTerminalInput(currentTerminal.termId, "\x03")}
                style={{ padding: "4px 8px", fontSize: 11 }}
                title="Send Ctrl+C (SIGINT)"
              >
                Ctrl+C
              </button>
              <button
                type="button"
                disabled={currentTerminal.closed}
                onClick={() => onSendTerminalInput(currentTerminal.termId, "\x04")}
                style={{ padding: "4px 8px", fontSize: 11 }}
                title="Send Ctrl+D (EOF)"
              >
                Ctrl+D
              </button>
              <button
                type="button"
                onClick={() => onClearTerminal(currentTerminal.termId)}
                style={{ padding: "4px 8px", fontSize: 11 }}
                title="Clear terminal buffer"
              >
                <Trash2 size={12} /> Clear
              </button>
            </>
          ) : null}
          <button
            type="button"
            onClick={onOpenTerminal}
            disabled={openingTerminal}
            style={{ padding: "4px 10px", fontSize: 11 }}
            title="Open a new interactive xterm.js PTY terminal tab (auto-boots disposable VM if idle)"
          >
            <Plus size={12} /> {openingTerminal ? "Booting PTY..." : "New Terminal"}
          </button>
        </div>
      </div>

      {activeTermTab === "main" || !currentTerminal ? (
        <>
          <div ref={scrollRef} className="scroll-area" style={{ background: "var(--bg-input)" }}>
            <pre className="mono-box">
              {consoleLines.length === 0
                ? "Drop Python files or a folder on the left (or click '+ New Terminal' to boot an interactive Linux VM shell) and click 'Run Isolated' to start."
                : consoleLines.map((l, idx) => {
                    const lineText = `[${l.timestamp}] [${l.stream}] ${l.text}`;
                    const nodes: React.ReactNode[] = [];
                    if (onJumpToLocation) {
                      const regex =
                        /File\s+"([^"]+\.py)",\s+line\s+(\d+)|([\w./-]+\.(?:py|ts|tsx|js|jsx|json|yaml|yml|toml|txt|md|sql|csv|sh)):(\d+)/g;
                      let last = 0;
                      let match: RegExpExecArray | null;
                      while ((match = regex.exec(lineText)) !== null) {
                        if (match.index > last) {
                          nodes.push(lineText.slice(last, match.index));
                        }
                        const rawPath = (match[1] ?? match[3] ?? "").trim();
                        const lineNum = Number(match[2] ?? match[4] ?? "1");
                        const cleanPath = rawPath.replace(/^\/(?:run\/sandbox|app)\//, "");
                        const matchedText = match[0];
                        nodes.push(
                          <button
                            key={`${idx}-${match.index}`}
                            type="button"
                            onClick={() => onJumpToLocation(cleanPath, lineNum)}
                            title={`Open ${cleanPath} at line ${lineNum} in Files & Editor`}
                            style={{
                              display: "inline",
                              background: "transparent",
                              border: "none",
                              padding: 0,
                              margin: 0,
                              font: "inherit",
                              color: "var(--accent-fg)",
                              textDecoration: "underline",
                              cursor: "pointer",
                            }}
                          >
                            {matchedText}
                          </button>,
                        );
                        last = regex.lastIndex;
                      }
                      if (last < lineText.length) {
                        nodes.push(lineText.slice(last));
                      }
                    }
                    return (
                      <div key={idx} style={{ whiteSpace: "pre-wrap", wordBreak: "break-word" }}>
                        {nodes.length > 0 ? nodes : lineText}
                      </div>
                    );
                  })}
            </pre>
          </div>
          {(hasActiveSession || running) && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                onSendConsoleCommand();
              }}
              style={{
                display: "flex",
                gap: 8,
                padding: "8px 12px",
                background: "var(--bg-surface)",
                borderTop: "1px solid var(--border)",
                alignItems: "center",
              }}
            >
              <select
                value={running ? consoleCmdMode : "shell"}
                onChange={(e) => setConsoleCmdMode(e.target.value as "shell" | "stdin")}
                style={{ width: 145 }}
                title="Choose between running OS shell commands inside the VM/container or typing into Python stdin"
              >
                <option value="shell">OS Shell (apt / sh)</option>
                {running && <option value="stdin">Python stdin</option>}
              </select>
              <input
                type="text"
                placeholder={
                  (running ? consoleCmdMode : "shell") === "shell"
                    ? "Run OS command inside sandbox (e.g. apt update && apt install -y network-manager, which nmcli)..."
                    : "Send interactive stdin input to running Python process..."
                }
                value={stdinInput}
                onChange={(e) => setStdinInput(e.target.value)}
                style={{ flex: 1 }}
              />
              <button type="submit" className="primary">
                <Send size={12} />{" "}
                {(running ? consoleCmdMode : "shell") === "shell" ? "Run Command" : "Send stdin"}
              </button>
            </form>
          )}
        </>
      ) : (
        <XTermSurface
          termId={currentTerminal.termId}
          output={currentTerminal.output}
          closed={currentTerminal.closed}
          xtermTheme={xtermTheme}
          onData={(data) => onSendTerminalInput(currentTerminal.termId, data)}
          onResize={(rows, cols) => onResizeTerminal(currentTerminal.termId, rows, cols)}
        />
      )}
    </div>
  );
}
