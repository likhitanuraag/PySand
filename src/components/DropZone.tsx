import { useState, type DragEvent } from "react";
import { FileUp, FolderOpen, Loader2, Sparkles, UploadCloud } from "lucide-react";
import type { StagedUploadFile } from "../api/sandbox";

interface DropZoneProps {
  running: boolean;
  loadingFiles: boolean;
  externalHover: boolean;
  onBrowserFilesDropped: (files: StagedUploadFile[]) => void;
  onPickFiles: () => void;
  onPickFolder: () => void;
}

const ENCODER = new TextEncoder();

function encodeTextFile(relativePath: string, text: string): StagedUploadFile {
  return {
    relativePath,
    bytes: Array.from(ENCODER.encode(text)),
  };
}

const SAMPLE_TEMPLATES: Record<string, () => StagedUploadFile[]> = {
  desktop_gui: () => [
    encodeTextFile(
      "tkinter_demo/main.py",
      `import sys
import tkinter as tk
from datetime import datetime

root = tk.Tk()
root.title("PySand Desktop App Preview")
root.geometry("480x280")
root.configure(bg="#0f172a")

count = {"n": 0}
title_lbl = tk.Label(root, text="Running Safely Inside Disposable VM", fg="#38bdf8", bg="#0f172a", font=("Sans", 15, "bold"))
title_lbl.pack(pady=(24, 8))

args_lbl = tk.Label(root, text=f"CLI Args: {sys.argv[1:]}", fg="#94a3b8", bg="#0f172a", font=("Sans", 11))
args_lbl.pack(pady=4)

clock_lbl = tk.Label(root, text="", fg="#e2e8f0", bg="#0f172a", font=("Monospace", 12))
clock_lbl.pack(pady=8)

counter_lbl = tk.Label(root, text="Clicks: 0", fg="#6ee7b7", bg="#0f172a", font=("Sans", 13, "bold"))
counter_lbl.pack(pady=8)

def increment():
    count["n"] += 1
    counter_lbl.config(text=f"Clicks: {count['n']}")
    print(f"Button clicked {count['n']} time(s)", flush=True)

tk.Button(root, text="Interact Inside Sandbox UI", command=increment, bg="#2563eb", fg="white", padx=14, pady=6).pack(pady=10)

def tick():
    clock_lbl.config(text=f"Sandbox Clock: {datetime.now().strftime('%H:%M:%S')}")
    root.after(1000, tick)

tick()
print("Tkinter window initialized!", flush=True)
root.mainloop()
`,
    ),
  ],
  web_dashboard: () => [
    encodeTextFile("flask_demo/requirements.txt", "flask\n"),
    encodeTextFile(
      "flask_demo/app.py",
      `import os
from flask import Flask, jsonify

app = Flask(__name__)

@app.route("/")
def index():
    greeting = os.environ.get("PYSAND_GREETING", "Hello from Disposable Linux VM!")
    return f"""
    <html>
      <body style="font-family:sans-serif;background:#0f172a;color:#e2e8f0;padding:32px;">
        <h2 style="color:#38bdf8;">PySand Web Dashboard Demo</h2>
        <p>{greeting}</p>
        <p>Env PID: {os.getpid()} • JSON endpoint at <a style="color:#6ee7b7;" href="/api/ping">/api/ping</a></p>
      </body>
    </html>
    """

@app.route("/api/ping")
def ping():
    return jsonify({"ok": True, "isolated": True, "pid": os.getpid()})

if __name__ == "__main__":
    print("Starting Flask server on port 5000...", flush=True)
    app.run(host="0.0.0.0", port=5000)
`,
    ),
  ],
  security_audit: () => [
    encodeTextFile(
      "audit_sample/main.py",
      `import os
import subprocess
import urllib.request
from pathlib import Path

print("=== PySand Security Audit Demo ===", flush=True)
print("Env sample:", os.environ.get("PATH", "")[:60], flush=True)

# Trigger a subprocess spawn for FS/Syscall Audit tab
proc_out = subprocess.check_output(["uname", "-a"], text=True).strip()
print("Guest kernel:", proc_out, flush=True)

# Write an output file inside VM RAM so Pull Outputs (.zip) lights up
out_file = Path("/run/sandbox/audit_report.txt")
out_file.write_text(f"Kernel: {proc_out}\\nSampled /etc/passwd line: " + Path("/etc/passwd").read_text().splitlines()[0] + "\\n")
print("Wrote /run/sandbox/audit_report.txt", flush=True)

# Attempt outbound HTTP request (observable in Network/HTTP inspector or blocked in offline mode)
try:
    with urllib.request.urlopen("https://httpbin.org/get", timeout=4) as resp:
        print("HTTPS response status:", resp.status, flush=True)
except Exception as exc:
    print("Outbound request blocked/failed cleanly:", exc, flush=True)

name = input("Interactive stdin check — enter a label (or press Send): ")
print(f"Received stdin input: {name}", flush=True)
`,
    ),
  ],
};

async function readDroppedEntries(dataTransfer: DataTransfer): Promise<StagedUploadFile[]> {
  const results: StagedUploadFile[] = [];
  const items = Array.from(dataTransfer.items);

  async function walkEntry(entry: FileSystemEntry, prefix: string): Promise<void> {
    if (entry.isFile) {
      const fileEntry = entry as FileSystemFileEntry;
      const file = await new Promise<File>((resolve, reject) => fileEntry.file(resolve, reject));
      const buf = new Uint8Array(await file.arrayBuffer());
      results.push({
        relativePath: prefix ? `${prefix}/${file.name}` : file.name,
        bytes: Array.from(buf),
      });
    } else if (entry.isDirectory) {
      const dirEntry = entry as FileSystemDirectoryEntry;
      const reader = dirEntry.createReader();
      const children = await new Promise<FileSystemEntry[]>((resolve, reject) => {
        const all: FileSystemEntry[] = [];
        const readBatch = () => {
          reader.readEntries((entries) => {
            if (entries.length === 0) resolve(all);
            else {
              all.push(...entries);
              readBatch();
            }
          }, reject);
        };
        readBatch();
      });
      const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
      for (const child of children) {
        await walkEntry(child, nextPrefix);
      }
    }
  }

  for (const item of items) {
    const entry = item.webkitGetAsEntry?.();
    if (entry) {
      await walkEntry(entry, "");
    } else if (item.kind === "file") {
      const file = item.getAsFile();
      if (file) {
        const buf = new Uint8Array(await file.arrayBuffer());
        results.push({ relativePath: file.name, bytes: Array.from(buf) });
      }
    }
  }
  return results;
}

export function DropZone({
  running,
  loadingFiles,
  externalHover,
  onBrowserFilesDropped,
  onPickFiles,
  onPickFolder,
}: DropZoneProps) {
  const [dragging, setDragging] = useState(false);

  const handleDrop = async (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragging(false);
    const files = await readDroppedEntries(e.dataTransfer);
    if (files.length > 0) {
      onBrowserFilesDropped(files);
    }
  };

  return (
    <div
      className={`dropzone ${dragging || externalHover ? "active" : ""}`}
      onDragOver={(e) => {
        e.preventDefault();
        setDragging(true);
      }}
      onDragLeave={() => setDragging(false)}
      onDrop={handleDrop}
    >
      {loadingFiles ? (
        <Loader2 size={26} color="var(--accent-fg)" style={{ marginBottom: 6, animation: "spin 1s linear infinite" }} />
      ) : (
        <UploadCloud size={26} color="var(--accent-fg)" style={{ marginBottom: 6 }} />
      )}
      <div style={{ fontSize: 13, fontWeight: 600 }}>
        {loadingFiles
          ? "Loading files into sandbox memory..."
          : running
            ? "Drop files to Push into Sandbox"
            : "Drop Python Files, Folders, or requirements.txt"}
      </div>
      <div style={{ fontSize: 11, color: "var(--text-muted)", marginTop: 4, marginBottom: 10 }}>
        Nothing is stored or executed on your host OS.
      </div>
      <div style={{ display: "flex", gap: 8, justifyContent: "center", flexWrap: "wrap" }}>
        <button type="button" onClick={onPickFiles} disabled={loadingFiles}>
          <FileUp size={13} /> Select Files
        </button>
        <button type="button" onClick={onPickFolder} disabled={loadingFiles}>
          <FolderOpen size={13} /> Select Folder
        </button>
      </div>
      <div style={{ marginTop: 8, display: "flex", alignItems: "center", justifyContent: "center", gap: 6 }}>
        <Sparkles size={12} color="var(--accent-fg)" />
        <select
          value=""
          disabled={loadingFiles}
          onChange={(e) => {
            const key = e.target.value;
            if (key && SAMPLE_TEMPLATES[key]) {
              onBrowserFilesDropped(SAMPLE_TEMPLATES[key]());
            }
          }}
          style={{ fontSize: 11, padding: "4px 8px" }}
          title="Load a ready-to-run Python sample straight into sandbox memory"
        >
          <option value="">Load Sample Template...</option>
          <option value="desktop_gui">Desktop GUI (Tkinter)</option>
          <option value="web_dashboard">Web Dashboard (Flask)</option>
          <option value="security_audit">Untrusted Script Audit</option>
        </select>
      </div>
    </div>
  );
}
