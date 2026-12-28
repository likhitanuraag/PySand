import { useEffect, useMemo, useRef, useState } from "react";
import * as XLSX from "xlsx";
import * as mammoth from "mammoth/mammoth.browser";
import { Document as DocxDocument, Packer, Paragraph, TextRun } from "docx";
import { marked } from "marked";
import * as pdfjsLib from "pdfjs-dist";
import pdfWorkerUrl from "pdfjs-dist/build/pdf.worker.min.mjs?url";
import {
  Archive,
  BarChart3,
  ChevronLeft,
  ChevronRight,
  Code2,
  Database,
  Download,
  Eye,
  FileCode2,
  FileSpreadsheet,
  FileText,
  FlaskConical,
  GitCompare,
  Image as ImageIcon,
  Play,
  Plus,
  RotateCcw,
  Save,
  Search,
  Table2,
  X,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import { inspectArchiveFile, inspectSqliteFile, searchSandboxProject, type StagedUploadFile } from "../api/sandbox";
import type {
  ArchiveEntryInfo,
  FileContentPreview,
  ProjectSearchMatch,
  SandboxFileEntry,
  SqliteInspectResponse,
} from "../types";

pdfjsLib.GlobalWorkerOptions.workerSrc = pdfWorkerUrl;

export interface OpenEditorTab {
  path: string;
  preview: FileContentPreview;
  draftText: string;
  dirty: boolean;
}

interface FileViewerTabProps {
  openTabs: OpenEditorTab[];
  activePath: string | null;
  files: SandboxFileEntry[];
  stagedPaths: string[];
  uploadedFiles: StagedUploadFile[];
  originalTexts: Record<string, string>;
  editedPaths: Set<string>;
  focusTarget?: { path: string; line: number; seq: number } | null;
  hasTestFiles?: boolean;
  running?: boolean;
  onSelectTab: (path: string) => void;
  onCloseTab: (path: string) => void;
  onOpenFile: (path: string, line?: number) => void;
  onChangeDraftText: (path: string, nextText: string) => void;
  onSaveText: (path: string, content: string) => Promise<void>;
  onSaveBinary: (path: string, contentB64: string) => Promise<void>;
  onRevertFile: (path: string) => Promise<void>;
  onPullFile: (path: string) => void;
  onRunFile?: (path: string) => void;
  onRunPytest?: () => void;
}

type FileKind =
  | "excel"
  | "csv"
  | "word"
  | "pdf"
  | "markdown"
  | "json"
  | "html"
  | "image"
  | "sqlite"
  | "archive"
  | "text"
  | "binary";

function detectFileKind(preview: FileContentPreview): FileKind {
  const lower = preview.path.toLowerCase();
  if (/\.(xlsx|xls|xlsm|xlsb|ods)$/.test(lower)) return "excel";
  if (/\.(csv|tsv)$/.test(lower)) return "csv";
  if (/\.docx$/.test(lower)) return "word";
  if (/\.pdf$/.test(lower)) return "pdf";
  if (/\.(md|mdx|markdown)$/.test(lower)) return "markdown";
  if (/\.(json|jsonl)$/.test(lower)) return "json";
  if (/\.(html|htm)$/.test(lower)) return "html";
  if (/\.(png|jpg|jpeg|gif|webp|svg|bmp|ico)$/.test(lower)) return "image";
  if (/\.(db|sqlite|sqlite3)$/.test(lower)) return "sqlite";
  if (/\.(zip|whl)$/.test(lower)) return "archive";
  if (!preview.isBinary) return "text";
  return "binary";
}

function fileLanguageLabel(path: string, kind: FileKind): string {
  const ext = path.split(".").pop()?.toLowerCase() || "";
  const map: Record<string, string> = {
    py: "Python",
    rs: "Rust",
    ts: "TypeScript",
    tsx: "TypeScript JSX",
    js: "JavaScript",
    jsx: "JavaScript JSX",
    json: "JSON",
    md: "Markdown",
    html: "HTML",
    css: "CSS",
    yaml: "YAML",
    yml: "YAML",
    toml: "TOML",
    sh: "Shell",
    sql: "SQL",
    csv: "CSV",
    tsv: "TSV",
    xlsx: "Excel Workbook",
    xls: "Excel 97-2003",
    ods: "OpenDocument Sheet",
    docx: "Word Document",
    pdf: "PDF Document",
    svg: "SVG Vector",
    png: "PNG Image",
    jpg: "JPEG Image",
    jpeg: "JPEG Image",
    db: "SQLite DB",
    sqlite: "SQLite DB",
    sqlite3: "SQLite DB",
    zip: "ZIP Archive",
    whl: "Python Wheel",
  };
  return map[ext] || kind.toUpperCase();
}

function formatBytes(size: number): string {
  if (size < 1024) return `${size} B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
  return `${(size / (1024 * 1024)).toFixed(1)} MB`;
}

function base64ToUint8Array(b64: string): Uint8Array {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

function sanitizeHtml(rawHtml: string): string {
  return rawHtml
    .replace(/<script[\s\S]*?>[\s\S]*?<\/script>/gi, "")
    .replace(/\son\w+\s*=\s*(['"]).*?\1/gi, "");
}

function parseDelimited(text: string, delimiter: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let inQuotes = false;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === delimiter) {
      row.push(field);
      field = "";
    } else if (ch === "\n") {
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else if (ch !== "\r") {
      field += ch;
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows.length > 0 ? rows : [[""]];
}

function serializeDelimited(rows: string[][], delimiter: string): string {
  return rows
    .map((r) =>
      r
        .map((cell) => {
          const val = cell ?? "";
          if (val.includes('"') || val.includes(delimiter) || val.includes("\n")) {
            return `"${val.replace(/"/g, '""')}"`;
          }
          return val;
        })
        .join(delimiter),
    )
    .join("\n");
}

function colIndexToLetter(idx: number): string {
  let n = idx + 1;
  let out = "";
  while (n > 0) {
    const rem = (n - 1) % 26;
    out = String.fromCharCode(65 + rem) + out;
    n = Math.floor((n - 1) / 26);
  }
  return out;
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

function SpreadsheetEditor({
  sheets,
  activeSheet,
  onSelectSheet,
  onChangeGrid,
  onAddSheet,
  readOnly,
}: {
  sheets: Record<string, string[][]>;
  activeSheet: string;
  onSelectSheet: (name: string) => void;
  onChangeGrid: (sheetName: string, nextRows: string[][]) => void;
  onAddSheet?: () => void;
  readOnly?: boolean;
}) {
  const [filter, setFilter] = useState("");
  const [showChart, setShowChart] = useState(false);
  const [chartCol, setChartCol] = useState<number>(1);
  const sheetNames = Object.keys(sheets);
  const rawRows = sheets[activeSheet] ?? [[""]];
  const maxCols = Math.max(1, ...rawRows.map((r) => r.length));

  const normalizedRows = rawRows.map((r) =>
    r.length < maxCols ? [...r, ...Array(maxCols - r.length).fill("")] : r,
  );

  const numericColumns = useMemo(() => {
    const cols: { idx: number; label: string }[] = [];
    for (let c = 0; c < maxCols; c++) {
      let numCount = 0;
      for (let r = 1; r < Math.min(normalizedRows.length, 40); r++) {
        const raw = (normalizedRows[r]?.[c] ?? "").trim();
        if (raw !== "" && Number.isFinite(Number(raw))) {
          numCount++;
        }
      }
      if (numCount >= 2) {
        cols.push({ idx: c, label: normalizedRows[0]?.[c]?.trim() || colIndexToLetter(c) });
      }
    }
    return cols;
  }, [normalizedRows, maxCols]);

  const effectiveChartCol = numericColumns.some((c) => c.idx === chartCol)
    ? chartCol
    : (numericColumns[0]?.idx ?? -1);

  const chartSeries = useMemo(() => {
    if (effectiveChartCol < 0) return [];
    const labelCol = normalizedRows[0]?.findIndex((_, idx) => idx !== effectiveChartCol) ?? 0;
    const pts: { label: string; value: number }[] = [];
    for (let r = 1; r < Math.min(normalizedRows.length, 32); r++) {
      const val = Number((normalizedRows[r]?.[effectiveChartCol] ?? "").trim());
      if (Number.isFinite(val)) {
        const lbl =
          (labelCol >= 0 ? normalizedRows[r]?.[labelCol] : "")?.trim() || `#${r}`;
        pts.push({ label: lbl, value: val });
      }
    }
    return pts;
  }, [normalizedRows, effectiveChartCol]);

  const visibleRowIndices = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return normalizedRows.map((_, i) => i);
    return normalizedRows
      .map((r, i) => ({ r, i }))
      .filter(({ r, i }) => i === 0 || r.some((cell) => String(cell).toLowerCase().includes(q)))
      .map(({ i }) => i);
  }, [normalizedRows, filter]);

  const updateCell = (rIdx: number, cIdx: number, val: string) => {
    const copy = normalizedRows.map((row) => [...row]);
    copy[rIdx][cIdx] = val;
    onChangeGrid(activeSheet, copy);
  };

  const addRow = () => {
    const copy = normalizedRows.map((row) => [...row]);
    copy.push(Array(maxCols).fill(""));
    onChangeGrid(activeSheet, copy);
  };

  const addCol = () => {
    const copy = normalizedRows.map((row) => [...row, ""]);
    onChangeGrid(activeSheet, copy);
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0 }}>
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 8,
          padding: "6px 12px",
          background: "var(--bg-surface)",
          borderBottom: "1px solid var(--border)",
          flexWrap: "wrap",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 4, flexWrap: "wrap" }}>
          {sheetNames.map((name) => (
            <button
              key={name}
              type="button"
              className={name === activeSheet ? "primary" : ""}
              onClick={() => onSelectSheet(name)}
              style={{ padding: "3px 9px", fontSize: 11 }}
            >
              {name}
            </button>
          ))}
          {onAddSheet && !readOnly && (
            <button type="button" onClick={onAddSheet} style={{ padding: "3px 8px", fontSize: 11 }}>
              <Plus size={11} /> Sheet
            </button>
          )}
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
          {numericColumns.length > 0 && (
            <>
              <button
                type="button"
                className={showChart ? "primary" : ""}
                onClick={() => setShowChart((v) => !v)}
                style={{ padding: "3px 8px", fontSize: 11 }}
                title="Toggle SVG Bar Chart for numeric columns"
              >
                <BarChart3 size={11} /> Chart
              </button>
              {showChart && numericColumns.length > 1 && (
                <select
                  value={effectiveChartCol}
                  onChange={(e) => setChartCol(Number(e.target.value))}
                  style={{ fontSize: 11, padding: "2px 6px" }}
                >
                  {numericColumns.map((col) => (
                    <option key={col.idx} value={col.idx}>
                      {col.label}
                    </option>
                  ))}
                </select>
              )}
            </>
          )}
          <div style={{ position: "relative", display: "flex", alignItems: "center" }}>
            <Search size={12} color="var(--text-muted)" style={{ position: "absolute", left: 8 }} />
            <input
              type="text"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
              placeholder="Filter rows..."
              style={{ paddingLeft: 26, fontSize: 11, width: 170 }}
            />
          </div>
          {!readOnly && (
            <>
              <button type="button" onClick={addRow} style={{ padding: "3px 8px", fontSize: 11 }}>
                <Plus size={11} /> Row
              </button>
              <button type="button" onClick={addCol} style={{ padding: "3px 8px", fontSize: 11 }}>
                <Plus size={11} /> Col
              </button>
            </>
          )}
        </div>
      </div>

      {showChart && chartSeries.length > 0 && (
        <div
          style={{
            padding: "10px 14px",
            background: "var(--bg-elevated)",
            borderBottom: "1px solid var(--border)",
          }}
        >
          <div style={{ fontSize: 11, color: "var(--text-muted)", marginBottom: 6, fontWeight: 600 }}>
            Column Chart — {numericColumns.find((c) => c.idx === effectiveChartCol)?.label} ({chartSeries.length}{" "}
            rows)
          </div>
          {(() => {
            const maxVal = Math.max(1, ...chartSeries.map((d) => Math.abs(d.value)));
            const barW = Math.max(18, Math.min(44, Math.floor(680 / chartSeries.length) - 6));
            const width = Math.max(320, chartSeries.length * (barW + 8) + 20);
            return (
              <div style={{ overflowX: "auto" }}>
                <svg width={width} height={132} style={{ display: "block" }}>
                  {chartSeries.map((pt, idx) => {
                    const h = Math.max(2, Math.round((Math.abs(pt.value) / maxVal) * 86));
                    const x = 10 + idx * (barW + 8);
                    const y = 96 - h;
                    return (
                      <g key={idx}>
                        <rect
                          x={x}
                          y={y}
                          width={barW}
                          height={h}
                          rx={4}
                          fill={pt.value < 0 ? "#ef4444" : "var(--accent)"}
                          opacity={0.88}
                        />
                        <text
                          x={x + barW / 2}
                          y={Math.max(11, y - 4)}
                          textAnchor="middle"
                          fontSize={9}
                          fill="var(--text-muted)"
                        >
                          {Number.isInteger(pt.value) ? pt.value : pt.value.toFixed(1)}
                        </text>
                        <text
                          x={x + barW / 2}
                          y={114}
                          textAnchor="middle"
                          fontSize={9}
                          fill="var(--text-dim)"
                        >
                          {pt.label.slice(0, 7)}
                        </text>
                      </g>
                    );
                  })}
                </svg>
              </div>
            );
          })()}
        </div>
      )}

      <div className="scroll-area" style={{ background: "var(--bg-input)" }}>
        <table
          style={{
            borderCollapse: "collapse",
            fontSize: 12,
            fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace",
            minWidth: "100%",
          }}
        >
          <thead>
            <tr>
              <th
                style={{
                  position: "sticky",
                  top: 0,
                  left: 0,
                  zIndex: 3,
                  background: "var(--bg-surface)",
                  border: "1px solid var(--border)",
                  padding: "5px 8px",
                  color: "var(--text-dim)",
                  minWidth: 44,
                }}
              >
                #
              </th>
              {Array.from({ length: maxCols }, (_, cIdx) => (
                <th
                  key={cIdx}
                  style={{
                    position: "sticky",
                    top: 0,
                    zIndex: 2,
                    background: "var(--bg-surface)",
                    border: "1px solid var(--border)",
                    padding: "5px 8px",
                    color: "var(--text-muted)",
                    fontWeight: 600,
                    minWidth: 120,
                    textAlign: "left",
                  }}
                >
                  {colIndexToLetter(cIdx)}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {visibleRowIndices.map((rIdx) => {
              const row = normalizedRows[rIdx];
              const isHeader = rIdx === 0;
              return (
                <tr key={rIdx}>
                  <td
                    style={{
                      position: "sticky",
                      left: 0,
                      zIndex: 1,
                      background: "var(--bg-surface)",
                      border: "1px solid var(--border)",
                      padding: "4px 8px",
                      color: "var(--text-dim)",
                      textAlign: "right",
                    }}
                  >
                    {rIdx + 1}
                  </td>
                  {row.map((cell, cIdx) => (
                    <td
                      key={cIdx}
                      style={{
                        border: "1px solid var(--border)",
                        padding: 0,
                        background: isHeader ? "var(--bg-hover)" : "transparent",
                      }}
                    >
                      <input
                        type="text"
                        value={cell}
                        readOnly={readOnly}
                        onChange={(e) => updateCell(rIdx, cIdx, e.target.value)}
                        style={{
                          width: "100%",
                          minWidth: 120,
                          border: "none",
                          borderRadius: 0,
                          background: "transparent",
                          color: isHeader ? "var(--text-strong)" : "var(--text-primary)",
                          fontWeight: isHeader ? 700 : 400,
                          padding: "5px 8px",
                          fontSize: 12,
                          outline: "none",
                        }}
                      />
                    </td>
                  ))}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function PdfCanvasViewer({ bytesB64 }: { bytesB64: string }) {
  const [pdfDoc, setPdfDoc] = useState<pdfjsLib.PDFDocumentProxy | null>(null);
  const [pageNum, setPageNum] = useState(1);
  const [numPages, setNumPages] = useState(0);
  const [scale, setScale] = useState(1.25);
  const [mode, setMode] = useState<"render" | "text">("render");
  const [extractedText, setExtractedText] = useState("");
  const [error, setError] = useState<string | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    let cancelled = false;
    setError(null);
    setPdfDoc(null);
    const bytes = base64ToUint8Array(bytesB64);
    const task = pdfjsLib.getDocument({ data: bytes });
    task.promise
      .then((doc) => {
        if (cancelled) return;
        setPdfDoc(doc);
        setNumPages(doc.numPages);
        setPageNum(1);
      })
      .catch((err) => {
        if (!cancelled) setError(String(err));
      });
    return () => {
      cancelled = true;
      void task.destroy();
    };
  }, [bytesB64]);

  useEffect(() => {
    if (!pdfDoc || mode !== "render") return;
    let cancelled = false;
    let renderTask: pdfjsLib.RenderTask | null = null;

    pdfDoc.getPage(pageNum).then((page) => {
      if (cancelled || !canvasRef.current) return;
      const viewport = page.getViewport({ scale });
      const canvas = canvasRef.current;
      const ctx = canvas.getContext("2d");
      if (!ctx) return;
      const dpr = window.devicePixelRatio || 1;
      canvas.width = Math.floor(viewport.width * dpr);
      canvas.height = Math.floor(viewport.height * dpr);
      canvas.style.width = `${Math.floor(viewport.width)}px`;
      canvas.style.height = `${Math.floor(viewport.height)}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      renderTask = page.render({ canvasContext: ctx, viewport, canvas });
      renderTask.promise.catch(() => {});
    });

    return () => {
      cancelled = true;
      renderTask?.cancel();
    };
  }, [pdfDoc, pageNum, scale, mode]);

  useEffect(() => {
    if (!pdfDoc || mode !== "text") return;
    let cancelled = false;
    (async () => {
      const chunks: string[] = [];
      for (let i = 1; i <= pdfDoc.numPages; i++) {
        const page = await pdfDoc.getPage(i);
        const content = await page.getTextContent();
        const line = content.items
          .map((item) => ("str" in item ? item.str : ""))
          .join(" ")
          .trim();
        chunks.push(`--- Page ${i} ---\n${line}`);
      }
      if (!cancelled) setExtractedText(chunks.join("\n\n"));
    })().catch((err) => {
      if (!cancelled) setError(String(err));
    });
    return () => {
      cancelled = true;
    };
  }, [pdfDoc, mode]);

  if (error) {
    return (
      <div style={{ padding: 20, color: "var(--danger-fg)", fontSize: 13 }}>
        Unable to parse PDF: {error}
      </div>
    );
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0 }}>
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          padding: "6px 12px",
          background: "var(--bg-surface)",
          borderBottom: "1px solid var(--border)",
          fontSize: 12,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
          <button
            type="button"
            disabled={pageNum <= 1}
            onClick={() => setPageNum((p) => Math.max(1, p - 1))}
            style={{ padding: "3px 8px", fontSize: 11 }}
          >
            <ChevronLeft size={12} /> Prev
          </button>
          <span style={{ color: "var(--text-muted)", fontSize: 11 }}>
            Page {pageNum} / {numPages || "…"}
          </span>
          <button
            type="button"
            disabled={pageNum >= numPages}
            onClick={() => setPageNum((p) => Math.min(numPages, p + 1))}
            style={{ padding: "3px 8px", fontSize: 11 }}
          >
            Next <ChevronRight size={12} />
          </button>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
          <button
            type="button"
            className={mode === "render" ? "primary" : ""}
            onClick={() => setMode("render")}
            style={{ padding: "3px 8px", fontSize: 11 }}
          >
            <Eye size={11} /> Pages
          </button>
          <button
            type="button"
            className={mode === "text" ? "primary" : ""}
            onClick={() => setMode("text")}
            style={{ padding: "3px 8px", fontSize: 11 }}
          >
            <FileText size={11} /> Extract Text
          </button>
          {mode === "render" && (
            <>
              <button
                type="button"
                onClick={() => setScale((s) => Math.max(0.5, Number((s - 0.25).toFixed(2))))}
                style={{ padding: "3px 7px", fontSize: 11 }}
              >
                <ZoomOut size={12} />
              </button>
              <span style={{ fontSize: 11, color: "var(--text-muted)", minWidth: 42, textAlign: "center" }}>
                {Math.round(scale * 100)}%
              </span>
              <button
                type="button"
                onClick={() => setScale((s) => Math.min(2.5, Number((s + 0.25).toFixed(2))))}
                style={{ padding: "3px 7px", fontSize: 11 }}
              >
                <ZoomIn size={12} />
              </button>
            </>
          )}
        </div>
      </div>

      <div className="scroll-area" style={{ padding: 20, textAlign: "center", background: "var(--bg-input)" }}>
        {mode === "render" ? (
          <canvas
            ref={canvasRef}
            style={{
              background: "#ffffff",
              borderRadius: 6,
              boxShadow: "0 10px 28px rgba(0,0,0,0.35)",
            }}
          />
        ) : (
          <pre className="mono-box" style={{ textAlign: "left", maxWidth: 860, margin: "0 auto" }}>
            {extractedText || "Extracting text..."}
          </pre>
        )}
      </div>
    </div>
  );
}

function ImageAssetViewer({ preview }: { preview: FileContentPreview }) {
  const [zoom, setZoom] = useState(1);
  const [dims, setDims] = useState<{ w: number; h: number } | null>(null);
  const ext = preview.path.split(".").pop()?.toLowerCase() || "png";

  const srcUrl = useMemo(() => {
    if (!preview.contentB64) return "";
    const mime =
      ext === "svg"
        ? "image/svg+xml"
        : ext === "jpg" || ext === "jpeg"
          ? "image/jpeg"
          : ext === "gif"
            ? "image/gif"
            : ext === "webp"
              ? "image/webp"
              : ext === "bmp"
                ? "image/bmp"
                : ext === "ico"
                  ? "image/x-icon"
                  : "image/png";
    return `data:${mime};base64,${preview.contentB64}`;
  }, [preview.contentB64, ext]);

  return (
    <div style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0 }}>
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          padding: "6px 12px",
          background: "var(--bg-surface)",
          borderBottom: "1px solid var(--border)",
          fontSize: 11,
          color: "var(--text-muted)",
        }}
      >
        <span>{dims ? `${dims.w} × ${dims.h} px` : "Loading dimensions..."}</span>
        <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
          <button type="button" onClick={() => setZoom((z) => Math.max(0.25, z - 0.25))} style={{ padding: "3px 7px" }}>
            <ZoomOut size={12} />
          </button>
          <span>{Math.round(zoom * 100)}%</span>
          <button type="button" onClick={() => setZoom(1)} style={{ padding: "3px 8px", fontSize: 11 }}>
            100%
          </button>
          <button type="button" onClick={() => setZoom((z) => Math.min(4, z + 0.25))} style={{ padding: "3px 7px" }}>
            <ZoomIn size={12} />
          </button>
        </div>
      </div>
      <div
        className="scroll-area checkerboard-bg"
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          padding: 24,
        }}
      >
        {srcUrl && (
          <img
            src={srcUrl}
            alt={preview.path}
            onLoad={(e) => setDims({ w: e.currentTarget.naturalWidth, h: e.currentTarget.naturalHeight })}
            style={{
              transform: `scale(${zoom})`,
              transformOrigin: "center",
              maxWidth: zoom === 1 ? "92%" : "none",
              maxHeight: zoom === 1 ? "92%" : "none",
              borderRadius: 6,
              boxShadow: "0 8px 24px rgba(0,0,0,0.35)",
            }}
          />
        )}
      </div>
    </div>
  );
}

function LineNumberedEditor({
  value,
  filePath,
  focusLine,
  focusSeq,
  onChange,
  onSaveShortcut,
}: {
  value: string;
  filePath: string;
  focusLine?: number;
  focusSeq?: number;
  onChange: (next: string) => void;
  onSaveShortcut: () => void;
}) {
  const gutterRef = useRef<HTMLDivElement | null>(null);
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const [cursorInfo, setCursorInfo] = useState({ line: 1, col: 1 });

  const lineCount = useMemo(() => Math.max(1, value.split("\n").length), [value]);
  const lineNumbers = useMemo(() => Array.from({ length: lineCount }, (_, i) => i + 1), [lineCount]);

  useEffect(() => {
    if (!focusLine || focusLine < 1) return;
    const el = textareaRef.current;
    if (!el) return;
    const targetTop = Math.max(0, (focusLine - 1) * 20 - 80);
    el.scrollTop = targetTop;
    if (gutterRef.current) gutterRef.current.scrollTop = targetTop;
    const lines = value.split("\n");
    const clampedLine = Math.min(focusLine, lines.length);
    let startOffset = 0;
    for (let i = 0; i < clampedLine - 1; i++) {
      startOffset += lines[i].length + 1;
    }
    const endOffset = startOffset + (lines[clampedLine - 1]?.length ?? 0);
    el.focus();
    el.setSelectionRange(startOffset, endOffset);
    setCursorInfo({ line: clampedLine, col: 1 });
  }, [focusLine, focusSeq, filePath]);

  const updateCursor = () => {
    const el = textareaRef.current;
    if (!el) return;
    const before = el.value.slice(0, el.selectionStart);
    const lines = before.split("\n");
    setCursorInfo({ line: lines.length, col: lines[lines.length - 1].length + 1 });
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0 }}>
      <div style={{ display: "flex", flex: 1, minHeight: 0, background: "var(--bg-input)" }}>
        <div
          ref={gutterRef}
          style={{
            width: 52,
            padding: "12px 8px 12px 4px",
            background: "var(--bg-surface)",
            borderRight: "1px solid var(--border)",
            color: "var(--text-dim)",
            fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace",
            fontSize: 12,
            lineHeight: "20px",
            textAlign: "right",
            overflow: "hidden",
            userSelect: "none",
          }}
        >
          {lineNumbers.map((n) => (
            <div
              key={n}
              style={
                focusLine === n || cursorInfo.line === n
                  ? {
                      background: focusLine === n ? "var(--accent-bg)" : "var(--bg-hover)",
                      color: focusLine === n ? "var(--accent-fg)" : "var(--text-strong)",
                      fontWeight: 700,
                      borderRadius: 3,
                    }
                  : undefined
              }
            >
              {n}
            </div>
          ))}
        </div>
        <textarea
          ref={textareaRef}
          value={value}
          onChange={(e) => {
            onChange(e.target.value);
            updateCursor();
          }}
          onClick={updateCursor}
          onKeyUp={updateCursor}
          onScroll={(e) => {
            if (gutterRef.current) {
              gutterRef.current.scrollTop = e.currentTarget.scrollTop;
            }
          }}
          onKeyDown={(e) => {
            if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "s") {
              e.preventDefault();
              onSaveShortcut();
              return;
            }
            if (e.key === "Tab") {
              e.preventDefault();
              const el = e.currentTarget;
              const indent = filePath.endsWith(".py") ? "    " : "  ";
              const start = el.selectionStart;
              const end = el.selectionEnd;
              const nextVal = value.slice(0, start) + indent + value.slice(end);
              onChange(nextVal);
              requestAnimationFrame(() => {
                el.selectionStart = el.selectionEnd = start + indent.length;
                updateCursor();
              });
            }
          }}
          spellCheck={false}
          style={{
            flex: 1,
            width: "100%",
            height: "100%",
            border: "none",
            borderRadius: 0,
            outline: "none",
            resize: "none",
            padding: "12px 14px",
            background: "var(--bg-input)",
            color: "var(--text-primary)",
            fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace",
            fontSize: 12,
            lineHeight: "20px",
            tabSize: filePath.endsWith(".py") ? 4 : 2,
          }}
        />
      </div>
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          padding: "4px 12px",
          background: "var(--bg-surface)",
          borderTop: "1px solid var(--border)",
          fontSize: 11,
          color: "var(--text-dim)",
        }}
      >
        <span>UTF-8 • Line-numbered Sandbox Editor (Cmd/Ctrl+S to save)</span>
        <span>
          Ln {cursorInfo.line}, Col {cursorInfo.col} • {lineCount} lines
        </span>
      </div>
    </div>
  );
}

function SqliteBrowser({
  filePath,
  stagedPaths,
  uploadedFiles,
}: {
  filePath: string;
  stagedPaths: string[];
  uploadedFiles: StagedUploadFile[];
}) {
  const [data, setData] = useState<SqliteInspectResponse | null>(null);
  const [selectedTable, setSelectedTable] = useState<string | null>(null);
  const [sql, setSql] = useState("");
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const runInspect = async (queryText?: string, tableName?: string) => {
    setLoading(true);
    setErr(null);
    try {
      const res = await inspectSqliteFile({
        path: filePath,
        paths: stagedPaths,
        uploadedFiles,
        sql: queryText,
      });
      setData(res);
      if (tableName) setSelectedTable(tableName);
      if (!tableName && !selectedTable && res.tables.length > 0) {
        setSelectedTable(res.tables[0].name);
      }
      if (queryText) setSql(queryText);
    } catch (e) {
      setErr(String(e));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    setSelectedTable(null);
    void runInspect();
  }, [filePath]);

  const rows = data?.result?.rows ?? [];
  const cols = data?.result?.columns ?? [];

  return (
    <div style={{ display: "flex", flex: 1, minHeight: 0, background: "var(--bg-input)" }}>
      <div
        style={{
          width: 210,
          borderRight: "1px solid var(--border)",
          background: "var(--bg-surface)",
          padding: 10,
          overflowY: "auto",
          flexShrink: 0,
        }}
      >
        <div style={{ fontSize: 11, fontWeight: 700, color: "var(--text-dim)", marginBottom: 8 }}>
          TABLES ({data?.tables.length ?? 0})
        </div>
        {(data?.tables ?? []).map((t) => (
          <button
            key={t.name}
            type="button"
            className={selectedTable === t.name ? "primary" : ""}
            onClick={() => void runInspect(`SELECT * FROM "${t.name.replace(/"/g, '""')}" LIMIT 100`, t.name)}
            style={{
              width: "100%",
              justifyContent: "space-between",
              marginBottom: 4,
              fontSize: 11,
              padding: "5px 8px",
            }}
          >
            <span style={{ overflow: "hidden", textOverflow: "ellipsis" }}>{t.name}</span>
            <span style={{ opacity: 0.75 }}>{t.rowCount}</span>
          </button>
        ))}
      </div>
      <div style={{ display: "flex", flexDirection: "column", flex: 1, minWidth: 0, minHeight: 0 }}>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (sql.trim()) void runInspect(sql.trim());
          }}
          style={{
            display: "flex",
            gap: 8,
            padding: "8px 12px",
            background: "var(--bg-topbar)",
            borderBottom: "1px solid var(--border)",
          }}
        >
          <input
            type="text"
            value={sql}
            onChange={(e) => setSql(e.target.value)}
            placeholder="Read-only SQL (SELECT / PRAGMA / EXPLAIN)..."
            style={{ flex: 1, fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace", fontSize: 12 }}
          />
          <button type="submit" className="primary" disabled={loading}>
            <Database size={12} /> {loading ? "Querying..." : "Run Query"}
          </button>
        </form>
        {err && <div style={{ padding: "8px 12px", color: "#f87171", fontSize: 12 }}>{err}</div>}
        <div className="scroll-area" style={{ padding: 0 }}>
          {cols.length === 0 ? (
            <div style={{ padding: 16, fontSize: 12, color: "var(--text-muted)" }}>
              {loading ? "Inspecting SQLite database..." : "Select a table or execute a read-only SELECT query."}
            </div>
          ) : (
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
              <thead>
                <tr>
                  {cols.map((c, idx) => (
                    <th
                      key={idx}
                      style={{
                        position: "sticky",
                        top: 0,
                        background: "var(--bg-surface)",
                        borderBottom: "1px solid var(--border)",
                        borderRight: "1px solid var(--border)",
                        padding: "6px 10px",
                        textAlign: "left",
                      }}
                    >
                      {c}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {rows.map((row, rIdx) => (
                  <tr key={rIdx}>
                    {row.map((cell, cIdx) => (
                      <td
                        key={cIdx}
                        style={{
                          borderBottom: "1px solid var(--border)",
                          borderRight: "1px solid var(--border)",
                          padding: "5px 10px",
                          fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace",
                        }}
                      >
                        {cell}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
}

function ArchiveTreeViewer({
  filePath,
  stagedPaths,
  uploadedFiles,
}: {
  filePath: string;
  stagedPaths: string[];
  uploadedFiles: StagedUploadFile[];
}) {
  const [entries, setEntries] = useState<ArchiveEntryInfo[]>([]);
  const [filter, setFilter] = useState("");
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    setErr(null);
    inspectArchiveFile({ path: filePath, paths: stagedPaths, uploadedFiles })
      .then(setEntries)
      .catch((e) => setErr(String(e)));
  }, [filePath]);

  const filtered = entries.filter((e) => !filter.trim() || e.path.toLowerCase().includes(filter.toLowerCase()));

  return (
    <div style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0, background: "var(--bg-input)" }}>
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          padding: "8px 12px",
          background: "var(--bg-surface)",
          borderBottom: "1px solid var(--border)",
        }}
      >
        <span style={{ fontSize: 11, color: "var(--text-muted)", fontWeight: 600 }}>
          <Archive size={12} style={{ verticalAlign: "middle", marginRight: 6 }} />
          Archive Contents ({filtered.length} / {entries.length} entries)
        </span>
        <input
          type="text"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder="Filter archive entries..."
          style={{ width: 220, fontSize: 11 }}
        />
      </div>
      {err && <div style={{ padding: 12, color: "#f87171", fontSize: 12 }}>{err}</div>}
      <div className="scroll-area" style={{ padding: 0 }}>
        <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
          <thead>
            <tr>
              <th style={{ textAlign: "left", padding: "6px 12px", borderBottom: "1px solid var(--border)" }}>
                Entry Path
              </th>
              <th style={{ textAlign: "right", padding: "6px 12px", borderBottom: "1px solid var(--border)" }}>
                Size
              </th>
              <th style={{ textAlign: "right", padding: "6px 12px", borderBottom: "1px solid var(--border)" }}>
                Compressed
              </th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((e, idx) => (
              <tr key={idx}>
                <td
                  style={{
                    padding: "5px 12px",
                    borderBottom: "1px solid var(--border)",
                    fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace",
                  }}
                >
                  {e.path}
                </td>
                <td style={{ padding: "5px 12px", borderBottom: "1px solid var(--border)", textAlign: "right" }}>
                  {e.isDir ? "dir" : formatBytes(e.size)}
                </td>
                <td style={{ padding: "5px 12px", borderBottom: "1px solid var(--border)", textAlign: "right" }}>
                  {e.isDir ? "—" : formatBytes(e.compressedSize)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function FileViewerTab({
  openTabs,
  activePath,
  files,
  stagedPaths,
  uploadedFiles,
  originalTexts,
  editedPaths,
  focusTarget,
  hasTestFiles,
  running,
  onSelectTab,
  onCloseTab,
  onOpenFile,
  onChangeDraftText,
  onSaveText,
  onSaveBinary,
  onRevertFile,
  onPullFile,
  onRunFile,
  onRunPytest,
}: FileViewerTabProps) {
  const activeTab = useMemo(
    () => openTabs.find((t) => t.path === activePath) ?? null,
    [openTabs, activePath],
  );
  const kind = activeTab ? detectFileKind(activeTab.preview) : "text";

  const [subMode, setSubMode] = useState<"primary" | "raw" | "preview" | "diff" | "hex">("primary");
  const [saving, setSaving] = useState(false);

  // Project-wide search state (Cmd/Ctrl+Shift+F)
  const [searchOpen, setSearchOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [searchResults, setSearchResults] = useState<ProjectSearchMatch[]>([]);
  const [searching, setSearching] = useState(false);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.shiftKey && e.key.toLowerCase() === "f") {
        e.preventDefault();
        setSearchOpen((v) => !v);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const runProjectSearch = async () => {
    if (!searchQuery.trim()) return;
    setSearching(true);
    try {
      const hits = await searchSandboxProject({
        query: searchQuery.trim(),
        paths: stagedPaths,
        uploadedFiles,
      });
      setSearchResults(hits);
    } finally {
      setSearching(false);
    }
  };

  // Excel workbook state
  const [excelSheets, setExcelSheets] = useState<Record<string, string[][]>>({});
  const [activeSheet, setActiveSheet] = useState<string>("Sheet1");
  const [excelDirty, setExcelDirty] = useState(false);

  // CSV grid state
  const [csvGrid, setCsvGrid] = useState<Record<string, string[][]>>({});
  const [csvDirty, setCsvDirty] = useState(false);

  // Word (.docx) state
  const [wordHtml, setWordHtml] = useState<string>("");
  const [wordDraftText, setWordDraftText] = useState<string>("");
  const [wordDirty, setWordDirty] = useState(false);

  // Sync specialized parsers when active file changes
  useEffect(() => {
    setSubMode("primary");
    setExcelDirty(false);
    setCsvDirty(false);
    setWordDirty(false);
    if (!activeTab) return;

    const k = detectFileKind(activeTab.preview);
    if (k === "excel" && activeTab.preview.contentB64) {
      try {
        const u8 = base64ToUint8Array(activeTab.preview.contentB64);
        const wb = XLSX.read(u8, { type: "array" });
        const parsed: Record<string, string[][]> = {};
        for (const name of wb.SheetNames) {
          const ws = wb.Sheets[name];
          const aoa = XLSX.utils.sheet_to_json(ws, { header: 1, raw: false }) as string[][];
          parsed[name] = aoa.length > 0 ? aoa.map((r) => r.map((c) => (c ?? "").toString())) : [[""]];
        }
        setExcelSheets(parsed);
        setActiveSheet(wb.SheetNames[0] || "Sheet1");
      } catch {
        setExcelSheets({ Error: [["Unable to parse workbook bytes"]] });
        setActiveSheet("Error");
      }
    } else if (k === "csv") {
      const delim = activeTab.path.toLowerCase().endsWith(".tsv") ? "\t" : ",";
      const rows = parseDelimited(activeTab.draftText, delim);
      setCsvGrid({ Data: rows });
    } else if (k === "word" && activeTab.preview.contentB64) {
      const u8 = base64ToUint8Array(activeTab.preview.contentB64);
      const ab = u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength) as ArrayBuffer;
      Promise.all([
        mammoth.convertToHtml({ arrayBuffer: ab }),
        mammoth.extractRawText({ arrayBuffer: ab }),
      ])
        .then(([htmlRes, txtRes]) => {
          setWordHtml(sanitizeHtml(htmlRes.value));
          setWordDraftText(txtRes.value);
        })
        .catch(() => {
          setWordHtml("<p>Unable to parse Word document (.docx).</p>");
          setWordDraftText("");
        });
    }
  }, [activeTab?.path, activeTab?.preview.contentB64]);

  const markdownHtml = useMemo(() => {
    if (!activeTab || kind !== "markdown") return "";
    return sanitizeHtml(String(marked.parse(activeTab.draftText, { async: false })));
  }, [activeTab?.draftText, kind]);

  const formattedJson = useMemo(() => {
    if (!activeTab || kind !== "json") return "";
    try {
      return JSON.stringify(JSON.parse(activeTab.draftText), null, 2);
    } catch (e) {
      return `Invalid JSON: ${String(e)}\n\n${activeTab.draftText}`;
    }
  }, [activeTab?.draftText, kind]);

  const originalText = activeTab ? originalTexts[activeTab.path] : undefined;
  const hasDiff = Boolean(
    activeTab &&
      !activeTab.preview.isBinary &&
      originalText !== undefined &&
      originalText !== activeTab.draftText,
  );
  const diffRows = useMemo(
    () => (hasDiff && activeTab ? computeLineDiff(originalText ?? "", activeTab.draftText) : []),
    [hasDiff, originalText, activeTab?.draftText],
  );

  const handleSaveCurrent = async () => {
    if (!activeTab) return;
    setSaving(true);
    try {
      if (kind === "excel") {
        const wb = XLSX.utils.book_new();
        for (const [name, rows] of Object.entries(excelSheets)) {
          const ws = XLSX.utils.aoa_to_sheet(rows);
          XLSX.utils.book_append_sheet(wb, ws, name.slice(0, 31));
        }
        const b64 = XLSX.write(wb, { type: "base64", bookType: "xlsx" }) as string;
        await onSaveBinary(activeTab.path, b64);
        setExcelDirty(false);
      } else if (kind === "csv" && subMode === "primary") {
        const delim = activeTab.path.toLowerCase().endsWith(".tsv") ? "\t" : ",";
        const serialized = serializeDelimited(csvGrid.Data ?? [[""]], delim);
        await onSaveText(activeTab.path, serialized);
        setCsvDirty(false);
      } else if (kind === "word" && subMode === "raw") {
        const paragraphs = wordDraftText
          .split(/\r?\n/)
          .map((line) => new Paragraph({ children: [new TextRun(line)] }));
        const doc = new DocxDocument({ sections: [{ children: paragraphs }] });
        const b64 = await Packer.toBase64String(doc);
        await onSaveBinary(activeTab.path, b64);
        setWordDirty(false);
      } else {
        await onSaveText(activeTab.path, activeTab.draftText);
        if (kind === "csv") {
          const delim = activeTab.path.toLowerCase().endsWith(".tsv") ? "\t" : ",";
          setCsvGrid({ Data: parseDelimited(activeTab.draftText, delim) });
          setCsvDirty(false);
        }
      }
    } finally {
      setSaving(false);
    }
  };

  const anyUnsaved = Boolean(activeTab && (activeTab.dirty || excelDirty || csvDirty || wordDirty));
  const isEditable =
    kind !== "pdf" &&
    kind !== "binary" &&
    kind !== "sqlite" &&
    kind !== "archive" &&
    !(kind === "image" && !activeTab?.path.toLowerCase().endsWith(".svg"));

  const projectSearchDrawer = searchOpen ? (
    <div
      style={{
        padding: "10px 12px",
        background: "var(--bg-elevated)",
        borderBottom: "1px solid var(--border)",
        display: "flex",
        flexDirection: "column",
        gap: 8,
      }}
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void runProjectSearch();
        }}
        style={{ display: "flex", gap: 8, alignItems: "center" }}
      >
        <Search size={13} color="var(--accent-fg)" />
        <input
          type="text"
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
          placeholder="Search across all sandbox files (Cmd/Ctrl+Shift+F)..."
          autoFocus
          style={{ flex: 1, fontSize: 12 }}
        />
        <button type="submit" className="primary" disabled={searching} style={{ fontSize: 11, padding: "4px 10px" }}>
          {searching ? "Searching..." : "Find All"}
        </button>
        <button type="button" onClick={() => setSearchOpen(false)} style={{ fontSize: 11, padding: "4px 8px" }}>
          <X size={12} />
        </button>
      </form>
      {searchResults.length > 0 && (
        <div style={{ maxHeight: 160, overflowY: "auto", fontSize: 11, fontFamily: "ui-monospace, Menlo, monospace" }}>
          {searchResults.map((hit, idx) => (
            <div
              key={idx}
              onClick={() => {
                onOpenFile(hit.path, hit.line);
                setSearchOpen(false);
              }}
              style={{
                padding: "4px 8px",
                cursor: "pointer",
                borderRadius: 4,
                display: "flex",
                gap: 8,
                borderBottom: "1px solid var(--border)",
              }}
            >
              <span style={{ color: "var(--accent-fg)", fontWeight: 600, flexShrink: 0 }}>
                {hit.path}:{hit.line}
              </span>
              <span style={{ color: "var(--text-muted)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                {hit.text}
              </span>
            </div>
          ))}
        </div>
      )}
    </div>
  ) : null;

  if (openTabs.length === 0 || !activeTab) {
    const fileEntries = files.filter((f) => !f.isDir && !f.path.includes("__pycache__"));
    return (
      <div style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0 }}>
        {projectSearchDrawer}
        <div
          className="scroll-area"
          style={{
            display: "flex",
            flexDirection: "column",
            alignItems: "center",
            justifyContent: "center",
            padding: 32,
            textAlign: "center",
          }}
        >
          <FileCode2 size={40} color="var(--accent-fg)" style={{ marginBottom: 12, opacity: 0.85 }} />
          <div style={{ fontSize: 16, fontWeight: 700, color: "var(--text-strong)", marginBottom: 6 }}>
            Multi-Format File Viewer &amp; Sandbox Editor
          </div>
          <div style={{ fontSize: 12, color: "var(--text-muted)", maxWidth: 480, lineHeight: 1.6 }}>
            Click any file or its <b>Eye icon</b> in the left tree to inspect and edit code, CSV/Excel spreadsheets,
            SQLite databases, Word documents (<code>.docx</code>), PDFs, ZIP/Wheel archives, Markdown, JSON, HTML, or
            images cleanly inside sandbox RAM.
          </div>
          <div style={{ marginTop: 14, display: "flex", gap: 8, flexWrap: "wrap", justifyContent: "center" }}>
            <button type="button" onClick={() => setSearchOpen((v) => !v)} style={{ fontSize: 11, padding: "5px 10px" }}>
              <Search size={12} /> Search Project (Cmd+Shift+F)
            </button>
            {hasTestFiles && onRunPytest && (
              <button
                type="button"
                className="primary"
                disabled={running}
                onClick={onRunPytest}
                style={{ fontSize: 11, padding: "5px 10px" }}
              >
                <FlaskConical size={12} /> Run Pytest
              </button>
            )}
          </div>
          {fileEntries.length > 0 && (
            <div style={{ marginTop: 18, display: "flex", gap: 8, flexWrap: "wrap", justifyContent: "center", maxWidth: 620 }}>
              {fileEntries.slice(0, 8).map((f) => (
                <button
                  key={f.path}
                  type="button"
                  onClick={() => onOpenFile(f.path)}
                  style={{ fontSize: 11, padding: "5px 10px" }}
                >
                  {f.path.endsWith(".xlsx") || f.path.endsWith(".csv") ? (
                    <FileSpreadsheet size={12} color="#34d399" />
                  ) : /\.(db|sqlite|sqlite3)$/i.test(f.path) ? (
                    <Database size={12} color="#38bdf8" />
                  ) : /\.(png|jpg|svg)$/i.test(f.path) ? (
                    <ImageIcon size={12} color="#f472b6" />
                  ) : (
                    <FileText size={12} color="var(--accent-fg)" />
                  )}
                  {f.path}
                </button>
              ))}
            </div>
          )}
        </div>
      </div>
    );
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0 }}>
      {projectSearchDrawer}
      {/* Open file tabs strip */}
      <div
        style={{
          display: "flex",
          alignItems: "center",
          gap: 4,
          padding: "5px 10px",
          background: "var(--bg-surface)",
          borderBottom: "1px solid var(--border)",
          overflowX: "auto",
        }}
      >
        {openTabs.map((t) => {
          const selected = t.path === activeTab.path;
          const tabDirty = selected ? anyUnsaved : t.dirty;
          const shortName = t.path.split("/").pop() || t.path;
          return (
            <div
              key={t.path}
              onClick={() => onSelectTab(t.path)}
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: 6,
                padding: "4px 8px",
                borderRadius: 6,
                fontSize: 11,
                fontWeight: 600,
                cursor: "pointer",
                background: selected ? "var(--bg-selected)" : "var(--btn-bg)",
                border: `1px solid ${selected ? "var(--accent-border)" : "var(--border)"}`,
                color: selected ? "var(--text-strong)" : "var(--text-muted)",
                flexShrink: 0,
              }}
              title={t.path}
            >
              <span>
                {shortName}
                {tabDirty ? " ●" : ""}
              </span>
              <span
                onClick={(e) => {
                  e.stopPropagation();
                  onCloseTab(t.path);
                }}
                style={{ display: "inline-flex", opacity: 0.7 }}
                title="Close file tab"
              >
                <X size={11} />
              </span>
            </div>
          );
        })}
      </div>

      {/* File action toolbar */}
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 8,
          padding: "6px 12px",
          background: "var(--bg-topbar)",
          borderBottom: "1px solid var(--border)",
          flexWrap: "wrap",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0 }}>
          <code style={{ fontSize: 12, color: "var(--text-strong)", overflow: "hidden", textOverflow: "ellipsis" }}>
            {activeTab.path}
          </code>
          <span className="badge badge-info">{fileLanguageLabel(activeTab.path, kind)}</span>
          <span style={{ fontSize: 11, color: "var(--text-dim)" }}>{formatBytes(activeTab.preview.size)}</span>
          {editedPaths.has(activeTab.path) && <span className="badge badge-warn">Modified in Sandbox</span>}
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
          {(kind === "csv" || kind === "excel") && (
            <>
              <button
                type="button"
                className={subMode === "primary" ? "primary" : ""}
                onClick={() => setSubMode("primary")}
                style={{ padding: "4px 9px", fontSize: 11 }}
              >
                <Table2 size={12} /> Sheet Grid
              </button>
              {kind === "csv" ? (
                <button
                  type="button"
                  className={subMode === "raw" ? "primary" : ""}
                  onClick={() => setSubMode("raw")}
                  style={{ padding: "4px 9px", fontSize: 11 }}
                >
                  <Code2 size={12} /> Raw Text
                </button>
              ) : (
                <button
                  type="button"
                  className={subMode === "hex" ? "primary" : ""}
                  onClick={() => setSubMode("hex")}
                  style={{ padding: "4px 9px", fontSize: 11 }}
                >
                  Hex
                </button>
              )}
            </>
          )}

          {kind === "word" && (
            <>
              <button
                type="button"
                className={subMode === "primary" ? "primary" : ""}
                onClick={() => setSubMode("primary")}
                style={{ padding: "4px 9px", fontSize: 11 }}
              >
                <Eye size={12} /> Document View
              </button>
              <button
                type="button"
                className={subMode === "raw" ? "primary" : ""}
                onClick={() => setSubMode("raw")}
                style={{ padding: "4px 9px", fontSize: 11 }}
              >
                <Code2 size={12} /> Edit Text (.docx)
              </button>
            </>
          )}

          {(kind === "markdown" || kind === "html" || kind === "json" || (kind === "image" && activeTab.path.toLowerCase().endsWith(".svg"))) && (
            <>
              <button
                type="button"
                className={subMode === "primary" ? "primary" : ""}
                onClick={() => setSubMode("primary")}
                style={{ padding: "4px 9px", fontSize: 11 }}
              >
                <Code2 size={12} /> Editor
              </button>
              <button
                type="button"
                className={subMode === "preview" ? "primary" : ""}
                onClick={() => setSubMode("preview")}
                style={{ padding: "4px 9px", fontSize: 11 }}
              >
                <Eye size={12} /> Rendered
              </button>
            </>
          )}

          {hasDiff && (
            <button
              type="button"
              className={subMode === "diff" ? "primary" : ""}
              onClick={() => setSubMode(subMode === "diff" ? "primary" : "diff")}
              style={{ padding: "4px 9px", fontSize: 11 }}
              title="Compare edited file against original disk file"
            >
              <GitCompare size={12} /> Diff
            </button>
          )}

          {editedPaths.has(activeTab.path) && originalText !== undefined && (
            <button
              type="button"
              onClick={() => void onRevertFile(activeTab.path)}
              style={{ padding: "4px 9px", fontSize: 11 }}
              title="Discard sandbox edits and restore original staged version"
            >
              <RotateCcw size={12} /> Revert
            </button>
          )}

          {isEditable && (
            <button
              type="button"
              className="primary"
              disabled={saving}
              onClick={() => void handleSaveCurrent()}
              style={{ padding: "4px 10px", fontSize: 11 }}
              title="Save edits into sandbox RAM & override cache (preserved on Re-Run & Fresh Boot)"
            >
              <Save size={12} /> {saving ? "Saving..." : anyUnsaved ? "Save Changes *" : "Save"}
            </button>
          )}

          <button
            type="button"
            className={searchOpen ? "primary" : ""}
            onClick={() => setSearchOpen((v) => !v)}
            style={{ padding: "4px 9px", fontSize: 11 }}
            title="Search across all sandbox files (Cmd/Ctrl+Shift+F)"
          >
            <Search size={12} /> Find
          </button>

          {activeTab.path.toLowerCase().endsWith(".py") && onRunFile && (
            <button
              type="button"
              className="primary"
              disabled={running}
              onClick={() => onRunFile(activeTab.path)}
              style={{ padding: "4px 9px", fontSize: 11 }}
              title="Set this file as Entry and execute inside the sandbox"
            >
              <Play size={12} /> Run File
            </button>
          )}

          {hasTestFiles && onRunPytest && (
            <button
              type="button"
              disabled={running}
              onClick={onRunPytest}
              style={{ padding: "4px 9px", fontSize: 11 }}
              title="Run pytest inside the isolated sandbox"
            >
              <FlaskConical size={12} /> Pytest
            </button>
          )}

          <button
            type="button"
            onClick={() => onPullFile(activeTab.path)}
            style={{ padding: "4px 9px", fontSize: 11 }}
            title="Export this file to your host Mac/PC"
          >
            <Download size={12} /> Export
          </button>
        </div>
      </div>

      {/* Main Viewer / Editor Canvas */}
      <div style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0 }}>
        {subMode === "diff" ? (
          <div className="scroll-area" style={{ background: "var(--bg-input)" }}>
            <pre className="mono-box">
              {diffRows.map((r, idx) => (
                <div
                  key={idx}
                  style={{
                    background:
                      r.kind === "add"
                        ? "#064e3b55"
                        : r.kind === "del"
                          ? "#7f1d1d55"
                          : "transparent",
                    color:
                      r.kind === "add"
                        ? "#6ee7b7"
                        : r.kind === "del"
                          ? "#fca5a5"
                          : "var(--text-muted)",
                  }}
                >
                  {r.kind === "add" ? "+ " : r.kind === "del" ? "- " : "  "}
                  {r.text}
                </div>
              ))}
            </pre>
          </div>
        ) : subMode === "hex" ? (
          <div className="scroll-area" style={{ background: "var(--bg-input)" }}>
            <pre className="mono-box">{activeTab.preview.hexPreview}</pre>
          </div>
        ) : kind === "excel" ? (
          <SpreadsheetEditor
            sheets={excelSheets}
            activeSheet={activeSheet}
            onSelectSheet={setActiveSheet}
            onChangeGrid={(name, nextRows) => {
              setExcelSheets((prev) => ({ ...prev, [name]: nextRows }));
              setExcelDirty(true);
            }}
            onAddSheet={() => {
              const name = `Sheet${Object.keys(excelSheets).length + 1}`;
              setExcelSheets((prev) => ({ ...prev, [name]: [["Column 1", "Column 2"], ["", ""]] }));
              setActiveSheet(name);
              setExcelDirty(true);
            }}
          />
        ) : kind === "csv" && subMode === "primary" ? (
          <SpreadsheetEditor
            sheets={csvGrid}
            activeSheet="Data"
            onSelectSheet={() => {}}
            onChangeGrid={(_name, nextRows) => {
              setCsvGrid({ Data: nextRows });
              const delim = activeTab.path.toLowerCase().endsWith(".tsv") ? "\t" : ",";
              onChangeDraftText(activeTab.path, serializeDelimited(nextRows, delim));
              setCsvDirty(true);
            }}
          />
        ) : kind === "word" ? (
          subMode === "raw" ? (
            <LineNumberedEditor
              value={wordDraftText}
              filePath={activeTab.path}
              onChange={(txt) => {
                setWordDraftText(txt);
                setWordDirty(true);
              }}
              onSaveShortcut={() => void handleSaveCurrent()}
            />
          ) : (
            <div className="scroll-area" style={{ padding: 20, background: "var(--bg-input)" }}>
              <div className="doc-paper" dangerouslySetInnerHTML={{ __html: wordHtml }} />
            </div>
          )
        ) : kind === "pdf" && activeTab.preview.contentB64 ? (
          <PdfCanvasViewer bytesB64={activeTab.preview.contentB64} />
        ) : kind === "image" && subMode !== "primary" ? (
          <ImageAssetViewer preview={activeTab.preview} />
        ) : kind === "image" && !activeTab.path.toLowerCase().endsWith(".svg") ? (
          <ImageAssetViewer preview={activeTab.preview} />
        ) : kind === "markdown" && subMode === "preview" ? (
          <div className="scroll-area" style={{ padding: 20, background: "var(--bg-input)" }}>
            <div className="doc-paper" dangerouslySetInnerHTML={{ __html: markdownHtml }} />
          </div>
        ) : kind === "html" && subMode === "preview" ? (
          <iframe
            title={activeTab.path}
            srcDoc={activeTab.draftText}
            sandbox=""
            style={{ flex: 1, width: "100%", border: "none", background: "#ffffff" }}
          />
        ) : kind === "json" && subMode === "preview" ? (
          <div className="scroll-area" style={{ background: "var(--bg-input)" }}>
            <pre className="mono-box">{formattedJson}</pre>
          </div>
        ) : kind === "sqlite" ? (
          <SqliteBrowser
            filePath={activeTab.path}
            stagedPaths={stagedPaths}
            uploadedFiles={uploadedFiles}
          />
        ) : kind === "archive" ? (
          <ArchiveTreeViewer
            filePath={activeTab.path}
            stagedPaths={stagedPaths}
            uploadedFiles={uploadedFiles}
          />
        ) : kind === "binary" ? (
          <div className="scroll-area" style={{ background: "var(--bg-input)" }}>
            <pre className="mono-box">{activeTab.preview.hexPreview}</pre>
          </div>
        ) : (
          <LineNumberedEditor
            value={activeTab.draftText}
            filePath={activeTab.path}
            focusLine={focusTarget?.path === activeTab.path ? focusTarget.line : undefined}
            focusSeq={focusTarget?.path === activeTab.path ? focusTarget.seq : undefined}
            onChange={(next) => onChangeDraftText(activeTab.path, next)}
            onSaveShortcut={() => void handleSaveCurrent()}
          />
        )}
      </div>
    </div>
  );
}
