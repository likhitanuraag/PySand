import { useEffect, useMemo, useState } from "react";
import {
  Archive,
  ChevronDown,
  ChevronRight,
  Download,
  Edit3,
  Eye,
  FilePlus,
  FileText,
  Folder,
  FolderOpen,
  FolderPlus,
  GitCompare,
  RefreshCw,
  Save,
} from "lucide-react";
import type { FileContentPreview, SandboxFileEntry } from "../types";

interface FileExplorerProps {
  files: SandboxFileEntry[];
  loadingFiles: boolean;
  selectedPath: string | null;
  preview: FileContentPreview | null;
  originalTexts: Record<string, string>;
  running: boolean;
  hasActiveSession: boolean;
  onRefresh: () => void;
  onInspectFile: (path: string) => void;
  onSaveFileEdit: (path: string, content: string) => Promise<void>;
  onCreateFile: (path: string) => Promise<void>;
  onCreateFolder: (path: string) => Promise<void>;
  onPullFile: (path: string) => void;
  onExportCreatedZip: () => void;
}

interface TreeNode {
  name: string;
  fullPath: string;
  isDir: boolean;
  entry?: SandboxFileEntry;
  children: TreeNode[];
}

function buildTree(entries: SandboxFileEntry[]): TreeNode[] {
  const root: TreeNode[] = [];

  function insertPath(entry: SandboxFileEntry) {
    const parts = entry.path.split("/").filter(Boolean);
    let currentList = root;
    let accum = "";

    for (let i = 0; i < parts.length; i++) {
      const part = parts[i];
      accum = accum ? `${accum}/${part}` : part;
      const isLast = i === parts.length - 1;
      const isDir = !isLast || entry.isDir;

      let node = currentList.find((n) => n.name === part && n.isDir === isDir);
      if (!node) {
        node = {
          name: part,
          fullPath: accum,
          isDir,
          entry: isLast ? entry : undefined,
          children: [],
        };
        currentList.push(node);
      } else if (isLast) {
        node.entry = entry;
      }
      currentList = node.children;
    }
  }

  for (const e of entries) {
    insertPath(e);
  }

  const sortNodes = (nodes: TreeNode[]) => {
    nodes.sort((a, b) => {
      if (a.isDir !== b.isDir) return a.isDir ? -1 : 1;
      return a.name.localeCompare(b.name);
    });
    for (const n of nodes) {
      if (n.children.length > 0) sortNodes(n.children);
    }
  };
  sortNodes(root);
  return root;
}

function formatBytes(size: number): string {
  if (size < 1024) return `${size} B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
  return `${(size / (1024 * 1024)).toFixed(1)} MB`;
}

function computeLineDiff(before: string, after: string): { kind: "same" | "del" | "add"; text: string }[] {
  const a = before.split("\n");
  const b = after.split("\n");
  const out: { kind: "same" | "del" | "add"; text: string }[] = [];
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    if (i < a.length && j < b.length && a[i] === b[j]) {
      out.push({ kind: "same", text: a[i] });
      i++;
      j++;
    } else if (j < b.length && (i >= a.length || !a.slice(i, i + 4).includes(b[j]))) {
      out.push({ kind: "add", text: b[j] });
      j++;
    } else if (i < a.length) {
      out.push({ kind: "del", text: a[i] });
      i++;
    }
  }
  return out;
}

export function FileExplorer({
  files,
  loadingFiles,
  selectedPath,
  preview,
  originalTexts,
  running,
  hasActiveSession,
  onRefresh,
  onInspectFile,
  onSaveFileEdit,
  onCreateFile,
  onCreateFolder,
  onPullFile,
  onExportCreatedZip,
}: FileExplorerProps) {
  const tree = useMemo(() => buildTree(files), [files]);
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [viewMode, setViewMode] = useState<"view" | "edit" | "diff">("view");
  const [draftText, setDraftText] = useState("");
  const [saving, setSaving] = useState(false);
  const [creatingKind, setCreatingKind] = useState<"file" | "folder" | null>(null);
  const [newPathInput, setNewPathInput] = useState("");

  useEffect(() => {
    setViewMode("view");
    setDraftText(preview?.textPreview ?? "");
  }, [preview?.path, preview?.textPreview]);

  useEffect(() => {
    setExpanded((prev) => {
      const next = { ...prev };
      for (const f of files) {
        const parts = f.path.split("/").filter(Boolean);
        let accum = "";
        const limit = f.isDir ? parts.length : parts.length - 1;
        for (let i = 0; i < limit; i++) {
          accum = accum ? `${accum}/${parts[i]}` : parts[i];
          if (!(accum in next)) next[accum] = true;
        }
      }
      return next;
    });
  }, [files]);

  const fileCount = files.filter((f) => !f.isDir).length;
  const generatedCount = files.filter(
    (f) => !f.isDir && !f.path.includes("__pycache__") && (f.origin === "generated" || f.origin === "created" || f.origin === "modified"),
  ).length;

  const folderCount = useMemo(() => {
    const dirs = new Set<string>();
    for (const f of files) {
      const parts = f.path.split("/").filter(Boolean);
      for (let i = 1; i < (f.isDir ? parts.length + 1 : parts.length); i++) {
        dirs.add(parts.slice(0, i).join("/"));
      }
    }
    return dirs.size;
  }, [files]);

  const toggleDir = (path: string) => {
    setExpanded((prev) => ({ ...prev, [path]: !(prev[path] ?? true) }));
  };

  const handleSave = async () => {
    if (!preview) return;
    setSaving(true);
    try {
      await onSaveFileEdit(preview.path, draftText);
      setViewMode("view");
    } finally {
      setSaving(false);
    }
  };

  const handleCreateSubmit = async () => {
    const clean = newPathInput.trim().replace(/^\/+/, "");
    if (!clean) return;
    setSaving(true);
    try {
      if (creatingKind === "file") {
        await onCreateFile(clean);
      } else if (creatingKind === "folder") {
        await onCreateFolder(clean);
      }
      setCreatingKind(null);
      setNewPathInput("");
    } finally {
      setSaving(false);
    }
  };

  const originalText = preview ? originalTexts[preview.path] : undefined;
  const hasDiff =
    Boolean(preview && !preview.isBinary && originalText !== undefined && originalText !== (preview.textPreview ?? ""));
  const diffRows = useMemo(
    () =>
      hasDiff && preview
        ? computeLineDiff(originalText ?? "", preview.textPreview ?? "")
        : [],
    [hasDiff, originalText, preview],
  );

  const renderNodes = (nodes: TreeNode[], depth: number) =>
    nodes.map((node) => {
      const isOpen = expanded[node.fullPath] ?? true;
      const origin = node.entry?.origin;
      const originColor =
        origin === "generated" || origin === "created"
          ? "badge-ok"
          : origin === "modified"
            ? "badge-warn"
            : "";

      if (node.isDir) {
        return (
          <div key={`dir:${node.fullPath}`}>
            <div
              className="file-row"
              style={{ paddingLeft: 10 + depth * 14 }}
              onClick={() => toggleDir(node.fullPath)}
            >
              <div style={{ display: "flex", alignItems: "center", gap: 5, minWidth: 0 }}>
                {isOpen ? <ChevronDown size={12} color="#94a3b8" /> : <ChevronRight size={12} color="#94a3b8" />}
                {isOpen ? <FolderOpen size={13} color="#fbbf24" /> : <Folder size={13} color="#fbbf24" />}
                <span style={{ fontWeight: 600, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                  {node.name}
                </span>
              </div>
              {origin && (
                <span className={`badge ${originColor}`} style={{ fontSize: 10 }}>
                  {origin}
                </span>
              )}
            </div>
            {isOpen && renderNodes(node.children, depth + 1)}
          </div>
        );
      }

      return (
        <div
          key={`file:${node.fullPath}`}
          className={`file-row ${selectedPath === node.fullPath ? "selected" : ""}`}
          style={{ paddingLeft: 24 + depth * 14 }}
          onClick={() => onInspectFile(node.fullPath)}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0 }}>
            <FileText size={13} color="#94a3b8" style={{ flexShrink: 0 }} />
            <span
              style={{
                overflow: "hidden",
                textOverflow: "ellipsis",
                whiteSpace: "nowrap",
              }}
              title={node.fullPath}
            >
              {node.name}
            </span>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
            {node.entry && (
              <span style={{ fontSize: 10, color: "#64748b" }}>{formatBytes(node.entry.size)}</span>
            )}
            {origin && (
              <span className={`badge ${originColor}`} style={{ fontSize: 10 }}>
                {origin}
              </span>
            )}
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                onInspectFile(node.fullPath);
              }}
              style={{ padding: "2px 6px", fontSize: 11 }}
              title="Inspect / Edit in sandbox"
            >
              <Eye size={11} />
            </button>
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                onPullFile(node.fullPath);
              }}
              style={{ padding: "2px 6px", fontSize: 11 }}
              title="Pull / Save file to host"
            >
              <Download size={11} />
            </button>
          </div>
        </div>
      );
    });

  return (
    <div style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0 }}>
      <div className="panel-header">
        <span>
          Tree ({fileCount}f, {folderCount}d)
        </span>
        <div style={{ display: "flex", gap: 4 }}>
          <button
            type="button"
            onClick={() => {
              setCreatingKind("file");
              setNewPathInput("main.py");
            }}
            style={{ padding: "3px 6px", fontSize: 11 }}
            title="Create new file directly inside sandbox RAM (zero host writes)"
          >
            <FilePlus size={12} />
          </button>
          <button
            type="button"
            onClick={() => {
              setCreatingKind("folder");
              setNewPathInput("src");
            }}
            style={{ padding: "3px 6px", fontSize: 11 }}
            title="Create new folder inside sandbox RAM"
          >
            <FolderPlus size={12} />
          </button>
          <button
            type="button"
            onClick={onExportCreatedZip}
            disabled={!hasActiveSession || generatedCount === 0}
            style={{ padding: "3px 6px", fontSize: 11 }}
            title="Export all created & modified sandbox files as .zip"
          >
            <Archive size={12} /> ({generatedCount})
          </button>
          <button
            type="button"
            onClick={onRefresh}
            disabled={!hasActiveSession && !running}
            style={{ padding: "3px 6px", fontSize: 11 }}
            title="Refresh sandbox files"
          >
            <RefreshCw size={12} />
          </button>
        </div>
      </div>

      {creatingKind && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void handleCreateSubmit();
          }}
          style={{
            display: "flex",
            gap: 4,
            padding: "6px 8px",
            background: "#0b1220",
            borderBottom: "1px solid #1e293b",
          }}
        >
          <input
            type="text"
            value={newPathInput}
            onChange={(e) => setNewPathInput(e.target.value)}
            placeholder={creatingKind === "file" ? "e.g. app/main.py" : "e.g. app/utils"}
            autoFocus
            style={{ flex: 1, fontSize: 11, padding: "4px 6px" }}
          />
          <button type="submit" className="primary" disabled={saving} style={{ padding: "4px 8px", fontSize: 11 }}>
            {saving ? "..." : "Create"}
          </button>
          <button
            type="button"
            onClick={() => setCreatingKind(null)}
            style={{ padding: "4px 6px", fontSize: 11 }}
          >
            ×
          </button>
        </form>
      )}

      {loadingFiles && (
        <div
          style={{
            padding: "6px 12px",
            fontSize: 11,
            background: "#0c4a6e55",
            color: "#7dd3fc",
            borderBottom: "1px solid #1e293b",
          }}
        >
          Loading files and scanning project structure...
        </div>
      )}

      <div className="scroll-area">
        {tree.length === 0 ? (
          <div style={{ padding: 14, fontSize: 12, color: "#64748b" }}>
            No files loaded yet. Drop files, select a template, or click <FilePlus size={12} /> to code straight in sandbox RAM.
          </div>
        ) : (
          renderNodes(tree, 0)
        )}
      </div>

      {preview && (
        <div style={{ borderTop: "1px solid #1e293b", maxHeight: "42%", display: "flex", flexDirection: "column" }}>
          <div className="panel-header">
            <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
              {preview.path} ({formatBytes(preview.size)})
            </span>
            <div style={{ display: "flex", gap: 4, flexShrink: 0 }}>
              {hasDiff && (
                <button
                  type="button"
                  className={viewMode === "diff" ? "primary" : ""}
                  onClick={() => setViewMode(viewMode === "diff" ? "view" : "diff")}
                  style={{ padding: "2px 7px", fontSize: 11 }}
                  title="Compare modified file against original staged contents"
                >
                  <GitCompare size={11} /> Diff
                </button>
              )}
              {!preview.isBinary && hasActiveSession && (
                viewMode === "edit" ? (
                  <button
                    type="button"
                    className="primary"
                    disabled={saving}
                    onClick={() => void handleSave()}
                    style={{ padding: "2px 8px", fontSize: 11 }}
                    title="Save edited file into sandbox RAM (ready for Warm Re-Run)"
                  >
                    <Save size={11} /> {saving ? "Saving..." : "Save RAM"}
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={() => setViewMode("edit")}
                    style={{ padding: "2px 8px", fontSize: 11 }}
                    title="Edit in-memory inside sandbox"
                  >
                    <Edit3 size={11} /> Edit
                  </button>
                )
              )}
              <button
                type="button"
                onClick={() => onPullFile(preview.path)}
                style={{ padding: "2px 8px", fontSize: 11 }}
              >
                <Download size={11} /> Pull
              </button>
            </div>
          </div>
          <div className="scroll-area" style={{ background: "#020617", display: "flex", flexDirection: "column" }}>
            {viewMode === "edit" ? (
              <textarea
                value={draftText}
                onChange={(e) => setDraftText(e.target.value)}
                spellCheck={false}
                style={{
                  width: "100%",
                  minHeight: 160,
                  flex: 1,
                  background: "#020617",
                  color: "#e2e8f0",
                  border: "none",
                  outline: "none",
                  padding: 10,
                  fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace",
                  fontSize: 11,
                  resize: "none",
                }}
              />
            ) : viewMode === "diff" ? (
              <pre className="mono-box" style={{ padding: 8 }}>
                {diffRows.map((r, idx) => (
                  <div
                    key={idx}
                    style={{
                      background: r.kind === "add" ? "#064e3b55" : r.kind === "del" ? "#7f1d1d55" : "transparent",
                      color: r.kind === "add" ? "#6ee7b7" : r.kind === "del" ? "#fca5a5" : "#94a3b8",
                    }}
                  >
                    {r.kind === "add" ? "+ " : r.kind === "del" ? "- " : "  "}
                    {r.text}
                  </div>
                ))}
              </pre>
            ) : (
              <pre className="mono-box">
                {preview.isBinary ? preview.hexPreview : (preview.textPreview ?? preview.hexPreview)}
              </pre>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
