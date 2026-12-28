import { useEffect, useMemo, useState } from "react";
import {
  Archive,
  ChevronDown,
  ChevronRight,
  Download,
  Eye,
  FileCode2,
  FilePlus,
  FileSpreadsheet,
  FileText,
  Folder,
  FolderOpen,
  FolderPlus,
  Image as ImageIcon,
  Pencil,
  RefreshCw,
  Trash2,
} from "lucide-react";
import type { SandboxFileEntry } from "../types";

interface FileExplorerProps {
  files: SandboxFileEntry[];
  loadingFiles: boolean;
  selectedPath: string | null;
  dirtyPaths: Set<string>;
  editedPaths: Set<string>;
  running: boolean;
  hasActiveSession: boolean;
  onRefresh: () => void;
  onInspectFile: (path: string) => void;
  onCreateFile: (path: string) => Promise<void>;
  onCreateFolder: (path: string) => Promise<void>;
  onRenamePath: (oldPath: string, newPath: string) => Promise<void>;
  onDeletePath: (path: string, isDir: boolean) => Promise<void>;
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

function FileTypeIcon({ name }: { name: string }) {
  const lower = name.toLowerCase();
  if (/\.(xlsx|xls|xlsm|ods|csv|tsv)$/.test(lower)) {
    return <FileSpreadsheet size={13} color="#34d399" style={{ flexShrink: 0 }} />;
  }
  if (/\.(png|jpg|jpeg|gif|webp|svg|bmp|ico)$/.test(lower)) {
    return <ImageIcon size={13} color="#f472b6" style={{ flexShrink: 0 }} />;
  }
  if (/\.(py|rs|ts|tsx|js|jsx|json|yaml|yml|toml|html|css|sh|sql)$/.test(lower)) {
    return <FileCode2 size={13} color="var(--accent-fg)" style={{ flexShrink: 0 }} />;
  }
  return <FileText size={13} color="var(--text-muted)" style={{ flexShrink: 0 }} />;
}

export function FileExplorer({
  files,
  loadingFiles,
  selectedPath,
  dirtyPaths,
  editedPaths,
  running,
  hasActiveSession,
  onRefresh,
  onInspectFile,
  onCreateFile,
  onCreateFolder,
  onRenamePath,
  onDeletePath,
  onPullFile,
  onExportCreatedZip,
}: FileExplorerProps) {
  const tree = useMemo(() => buildTree(files), [files]);
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [creatingKind, setCreatingKind] = useState<"file" | "folder" | null>(null);
  const [newPathInput, setNewPathInput] = useState("");
  const [creating, setCreating] = useState(false);
  const [renamingPath, setRenamingPath] = useState<string | null>(null);
  const [renameInput, setRenameInput] = useState("");
  const [confirmDeleteTarget, setConfirmDeleteTarget] = useState<{ path: string; isDir: boolean } | null>(null);
  const [busyOp, setBusyOp] = useState(false);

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
    (f) =>
      !f.isDir &&
      !f.path.includes("__pycache__") &&
      (f.origin === "generated" || f.origin === "created" || f.origin === "modified" || editedPaths.has(f.path)),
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

  const handleCreateSubmit = async () => {
    const clean = newPathInput.trim().replace(/^\/+/, "");
    if (!clean) return;
    setCreating(true);
    try {
      if (creatingKind === "file") {
        await onCreateFile(clean);
      } else if (creatingKind === "folder") {
        await onCreateFolder(clean);
      }
      setCreatingKind(null);
      setNewPathInput("");
    } finally {
      setCreating(false);
    }
  };

  const handleRenameSubmit = async () => {
    if (!renamingPath) return;
    const cleanNew = renameInput.trim().replace(/^\/+/, "");
    if (!cleanNew || cleanNew === renamingPath) {
      setRenamingPath(null);
      return;
    }
    setBusyOp(true);
    try {
      await onRenamePath(renamingPath, cleanNew);
      setRenamingPath(null);
      setRenameInput("");
    } finally {
      setBusyOp(false);
    }
  };

  const handleConfirmDelete = async () => {
    if (!confirmDeleteTarget) return;
    setBusyOp(true);
    try {
      await onDeletePath(confirmDeleteTarget.path, confirmDeleteTarget.isDir);
      setConfirmDeleteTarget(null);
    } finally {
      setBusyOp(false);
    }
  };

  const renderNodes = (nodes: TreeNode[], depth: number) =>
    nodes.map((node) => {
      const isOpen = expanded[node.fullPath] ?? true;
      const origin = editedPaths.has(node.fullPath) ? "edited" : node.entry?.origin;
      const originColor =
        origin === "generated" || origin === "created"
          ? "badge-ok"
          : origin === "modified" || origin === "edited"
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
                {isOpen ? (
                  <ChevronDown size={12} color="var(--text-muted)" />
                ) : (
                  <ChevronRight size={12} color="var(--text-muted)" />
                )}
                {isOpen ? (
                  <FolderOpen size={13} color="#fbbf24" />
                ) : (
                  <Folder size={13} color="#fbbf24" />
                )}
                <span
                  style={{
                    fontWeight: 600,
                    overflow: "hidden",
                    textOverflow: "ellipsis",
                    whiteSpace: "nowrap",
                  }}
                >
                  {node.name}
                </span>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
                {origin && (
                  <span className={`badge ${originColor}`} style={{ fontSize: 10 }}>
                    {origin}
                  </span>
                )}
                <button
                  type="button"
                  disabled={running || busyOp}
                  onClick={(e) => {
                    e.stopPropagation();
                    setConfirmDeleteTarget(null);
                    setCreatingKind(null);
                    setRenamingPath(node.fullPath);
                    setRenameInput(node.fullPath);
                  }}
                  style={{ padding: "2px 5px", fontSize: 11 }}
                  title={`Rename folder ${node.fullPath} inside sandbox RAM`}
                >
                  <Pencil size={10} />
                </button>
                <button
                  type="button"
                  disabled={running || busyOp}
                  onClick={(e) => {
                    e.stopPropagation();
                    setRenamingPath(null);
                    setCreatingKind(null);
                    setConfirmDeleteTarget({ path: node.fullPath, isDir: true });
                  }}
                  style={{ padding: "2px 5px", fontSize: 11 }}
                  title={`Delete folder ${node.fullPath} from sandbox RAM`}
                >
                  <Trash2 size={10} />
                </button>
              </div>
            </div>
            {isOpen && renderNodes(node.children, depth + 1)}
          </div>
        );
      }

      const isDirty = dirtyPaths.has(node.fullPath);

      return (
        <div
          key={`file:${node.fullPath}`}
          className={`file-row ${selectedPath === node.fullPath ? "selected" : ""}`}
          style={{ paddingLeft: 24 + depth * 14 }}
          onClick={() => onInspectFile(node.fullPath)}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0 }}>
            <FileTypeIcon name={node.name} />
            <span
              style={{
                overflow: "hidden",
                textOverflow: "ellipsis",
                whiteSpace: "nowrap",
              }}
              title={node.fullPath}
            >
              {node.name}
              {isDirty ? " •" : ""}
            </span>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
            {node.entry && (
              <span style={{ fontSize: 10, color: "var(--text-dim)" }}>
                {formatBytes(node.entry.size)}
              </span>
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
              title="Open in File Viewer & Editor tab"
            >
              <Eye size={11} />
            </button>
            <button
              type="button"
              disabled={running || busyOp}
              onClick={(e) => {
                e.stopPropagation();
                setConfirmDeleteTarget(null);
                setCreatingKind(null);
                setRenamingPath(node.fullPath);
                setRenameInput(node.fullPath);
              }}
              style={{ padding: "2px 5px", fontSize: 11 }}
              title={`Rename ${node.fullPath} inside sandbox RAM`}
            >
              <Pencil size={10} />
            </button>
            <button
              type="button"
              disabled={running || busyOp}
              onClick={(e) => {
                e.stopPropagation();
                setRenamingPath(null);
                setCreatingKind(null);
                setConfirmDeleteTarget({ path: node.fullPath, isDir: false });
              }}
              style={{ padding: "2px 5px", fontSize: 11 }}
              title={`Delete ${node.fullPath} from sandbox RAM`}
            >
              <Trash2 size={10} />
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
            background: "var(--bg-surface)",
            borderBottom: "1px solid var(--border)",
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
          <button type="submit" className="primary" disabled={creating} style={{ padding: "4px 8px", fontSize: 11 }}>
            {creating ? "..." : "Create"}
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

      {renamingPath && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void handleRenameSubmit();
          }}
          style={{
            display: "flex",
            gap: 4,
            padding: "6px 8px",
            background: "var(--bg-surface)",
            borderBottom: "1px solid var(--border)",
          }}
        >
          <input
            type="text"
            value={renameInput}
            onChange={(e) => setRenameInput(e.target.value)}
            placeholder="New sandbox path..."
            autoFocus
            style={{ flex: 1, fontSize: 11, padding: "4px 6px" }}
          />
          <button type="submit" className="primary" disabled={busyOp} style={{ padding: "4px 8px", fontSize: 11 }}>
            {busyOp ? "..." : "Rename"}
          </button>
          <button
            type="button"
            onClick={() => setRenamingPath(null)}
            style={{ padding: "4px 6px", fontSize: 11 }}
          >
            ×
          </button>
        </form>
      )}

      {confirmDeleteTarget && (
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 6,
            padding: "6px 8px",
            background: "var(--danger-bg)",
            color: "var(--danger-fg)",
            borderBottom: "1px solid var(--danger-fg)",
            fontSize: 11,
          }}
        >
          <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
            Delete {confirmDeleteTarget.isDir ? "folder" : "file"} <code>{confirmDeleteTarget.path}</code>?
          </span>
          <div style={{ display: "flex", gap: 4, flexShrink: 0 }}>
            <button
              type="button"
              className="danger"
              disabled={busyOp}
              onClick={() => void handleConfirmDelete()}
              style={{ padding: "3px 8px", fontSize: 11 }}
            >
              {busyOp ? "..." : "Delete"}
            </button>
            <button
              type="button"
              onClick={() => setConfirmDeleteTarget(null)}
              style={{ padding: "3px 6px", fontSize: 11 }}
            >
              Cancel
            </button>
          </div>
        </div>
      )}

      {loadingFiles && (
        <div
          style={{
            padding: "6px 12px",
            fontSize: 11,
            background: "var(--info-bg)",
            color: "var(--info-fg)",
            borderBottom: "1px solid var(--border)",
          }}
        >
          Loading files and scanning project structure...
        </div>
      )}

      <div className="scroll-area">
        {tree.length === 0 ? (
          <div style={{ padding: 14, fontSize: 12, color: "var(--text-dim)" }}>
            No files loaded yet. Drop files, select a template, or click <FilePlus size={12} /> to code straight in sandbox RAM.
          </div>
        ) : (
          renderNodes(tree, 0)
        )}
      </div>
    </div>
  );
}
