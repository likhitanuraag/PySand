export type ThemeId = "midnight" | "obsidian" | "nordic" | "amber" | "daylight";

export interface PySandTheme {
  id: ThemeId;
  name: string;
  swatch: string;
  colorScheme: "dark" | "light";
  vars: Record<string, string>;
  xterm: {
    background: string;
    foreground: string;
    cursor: string;
    selectionBackground: string;
  };
}

export const PYSAND_THEMES: PySandTheme[] = [
  {
    id: "midnight",
    name: "Midnight Slate",
    swatch: "#38bdf8",
    colorScheme: "dark",
    vars: {
      "--bg-app": "#090d16",
      "--bg-topbar": "#0f172a",
      "--bg-sidebar": "#0b1120",
      "--bg-surface": "#0f172a",
      "--bg-input": "#020617",
      "--bg-hover": "#1e293b66",
      "--bg-selected": "#1e3a8a55",
      "--border": "#1e293b",
      "--border-strong": "#334155",
      "--text-primary": "#e2e8f0",
      "--text-strong": "#f8fafc",
      "--text-muted": "#94a3b8",
      "--text-dim": "#64748b",
      "--accent": "#2563eb",
      "--accent-border": "#3b82f6",
      "--accent-hover": "#1d4ed8",
      "--accent-fg": "#38bdf8",
      "--badge-bg": "#1e293b",
      "--badge-fg": "#94a3b8",
      "--ok-bg": "#064e3b",
      "--ok-fg": "#6ee7b7",
      "--warn-bg": "#451a03",
      "--warn-fg": "#fcd34d",
      "--danger-bg": "#450a0a",
      "--danger-fg": "#fca5a5",
      "--info-bg": "#0c4a6e",
      "--info-fg": "#7dd3fc",
      "--btn-bg": "#1e293b",
      "--btn-hover": "#334155",
      "--btn-fg": "#f8fafc",
    },
    xterm: {
      background: "#020617",
      foreground: "#e2e8f0",
      cursor: "#38bdf8",
      selectionBackground: "#1e3a8a",
    },
  },
  {
    id: "obsidian",
    name: "Obsidian Cyber",
    swatch: "#10b981",
    colorScheme: "dark",
    vars: {
      "--bg-app": "#050708",
      "--bg-topbar": "#0a0e10",
      "--bg-sidebar": "#070b0d",
      "--bg-surface": "#0d1316",
      "--bg-input": "#030506",
      "--bg-hover": "#14242077",
      "--bg-selected": "#065f4655",
      "--border": "#162026",
      "--border-strong": "#22343c",
      "--text-primary": "#e2f1ec",
      "--text-strong": "#f4fffb",
      "--text-muted": "#8da9a0",
      "--text-dim": "#58736b",
      "--accent": "#059669",
      "--accent-border": "#10b981",
      "--accent-hover": "#047857",
      "--accent-fg": "#34d399",
      "--badge-bg": "#122022",
      "--badge-fg": "#8da9a0",
      "--ok-bg": "#064e3b",
      "--ok-fg": "#6ee7b7",
      "--warn-bg": "#451a03",
      "--warn-fg": "#fcd34d",
      "--danger-bg": "#450a0a",
      "--danger-fg": "#fca5a5",
      "--info-bg": "#083344",
      "--info-fg": "#67e8f9",
      "--btn-bg": "#121c20",
      "--btn-hover": "#1b2a30",
      "--btn-fg": "#ecfdf5",
    },
    xterm: {
      background: "#030506",
      foreground: "#e2f1ec",
      cursor: "#34d399",
      selectionBackground: "#065f46",
    },
  },
  {
    id: "nordic",
    name: "Nordic Frost",
    swatch: "#88c0d0",
    colorScheme: "dark",
    vars: {
      "--bg-app": "#242933",
      "--bg-topbar": "#2e3440",
      "--bg-sidebar": "#292f3a",
      "--bg-surface": "#2e3440",
      "--bg-input": "#1e222a",
      "--bg-hover": "#3b425288",
      "--bg-selected": "#4c566a88",
      "--border": "#3b4252",
      "--border-strong": "#4c566a",
      "--text-primary": "#e5e9f0",
      "--text-strong": "#eceff4",
      "--text-muted": "#b8c2d1",
      "--text-dim": "#818da1",
      "--accent": "#5e81ac",
      "--accent-border": "#81a1c1",
      "--accent-hover": "#4c6d96",
      "--accent-fg": "#88c0d0",
      "--badge-bg": "#3b4252",
      "--badge-fg": "#d8dee9",
      "--ok-bg": "#2b4d3f",
      "--ok-fg": "#a3be8c",
      "--warn-bg": "#523d23",
      "--warn-fg": "#ebcb8b",
      "--danger-bg": "#52252b",
      "--danger-fg": "#df8890",
      "--info-bg": "#2e465c",
      "--info-fg": "#88c0d0",
      "--btn-bg": "#3b4252",
      "--btn-hover": "#434c5e",
      "--btn-fg": "#eceff4",
    },
    xterm: {
      background: "#1e222a",
      foreground: "#e5e9f0",
      cursor: "#88c0d0",
      selectionBackground: "#434c5e",
    },
  },
  {
    id: "amber",
    name: "Amber Graphite",
    swatch: "#f59e0b",
    colorScheme: "dark",
    vars: {
      "--bg-app": "#12100e",
      "--bg-topbar": "#1a1714",
      "--bg-sidebar": "#151210",
      "--bg-surface": "#1c1814",
      "--bg-input": "#0c0a08",
      "--bg-hover": "#2b241d88",
      "--bg-selected": "#78350f66",
      "--border": "#2a231c",
      "--border-strong": "#44382c",
      "--text-primary": "#ede5dc",
      "--text-strong": "#fffaf5",
      "--text-muted": "#b8a898",
      "--text-dim": "#857463",
      "--accent": "#d97706",
      "--accent-border": "#f59e0b",
      "--accent-hover": "#b45309",
      "--accent-fg": "#fbbf24",
      "--badge-bg": "#29221b",
      "--badge-fg": "#d6c5b3",
      "--ok-bg": "#14452f",
      "--ok-fg": "#86efac",
      "--warn-bg": "#5c3409",
      "--warn-fg": "#fde68a",
      "--danger-bg": "#521616",
      "--danger-fg": "#fca5a5",
      "--info-bg": "#3b2c1a",
      "--info-fg": "#fcd34d",
      "--btn-bg": "#28211b",
      "--btn-hover": "#382e25",
      "--btn-fg": "#fff7ed",
    },
    xterm: {
      background: "#0c0a08",
      foreground: "#ede5dc",
      cursor: "#fbbf24",
      selectionBackground: "#78350f",
    },
  },
  {
    id: "daylight",
    name: "Daylight Crisp",
    swatch: "#0284c7",
    colorScheme: "light",
    vars: {
      "--bg-app": "#f1f5f9",
      "--bg-topbar": "#ffffff",
      "--bg-sidebar": "#f8fafc",
      "--bg-surface": "#ffffff",
      "--bg-input": "#ffffff",
      "--bg-hover": "#e2e8f088",
      "--bg-selected": "#dbeafe",
      "--border": "#e2e8f0",
      "--border-strong": "#cbd5e1",
      "--text-primary": "#0f172a",
      "--text-strong": "#020617",
      "--text-muted": "#475569",
      "--text-dim": "#64748b",
      "--accent": "#2563eb",
      "--accent-border": "#1d4ed8",
      "--accent-hover": "#1d4ed8",
      "--accent-fg": "#0284c7",
      "--badge-bg": "#e2e8f0",
      "--badge-fg": "#334155",
      "--ok-bg": "#dcfce7",
      "--ok-fg": "#166534",
      "--warn-bg": "#fef3c7",
      "--warn-fg": "#92400e",
      "--danger-bg": "#fee2e2",
      "--danger-fg": "#991b1b",
      "--info-bg": "#e0f2fe",
      "--info-fg": "#075985",
      "--btn-bg": "#f8fafc",
      "--btn-hover": "#e2e8f0",
      "--btn-fg": "#0f172a",
    },
    xterm: {
      background: "#f8fafc",
      foreground: "#0f172a",
      cursor: "#2563eb",
      selectionBackground: "#bfdbfe",
    },
  },
];

export const THEME_STORAGE_KEY = "pysand.theme.v1";

export function loadSavedThemeId(): ThemeId {
  try {
    const val = localStorage.getItem(THEME_STORAGE_KEY);
    if (val && PYSAND_THEMES.some((t) => t.id === val)) {
      return val as ThemeId;
    }
  } catch {
    // ignore storage errors
  }
  return "midnight";
}

export function getThemeById(id: ThemeId): PySandTheme {
  return PYSAND_THEMES.find((t) => t.id === id) ?? PYSAND_THEMES[0];
}

export function applyThemeToDocument(theme: PySandTheme): void {
  const root = document.documentElement;
  root.style.colorScheme = theme.colorScheme;
  root.setAttribute("data-theme", theme.id);
  for (const [k, v] of Object.entries(theme.vars)) {
    root.style.setProperty(k, v);
  }
}
