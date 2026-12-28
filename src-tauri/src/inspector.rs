use std::{collections::BTreeSet, fs, path::Path};

use walkdir::WalkDir;

use crate::models::{
    DetectedUiKind, PreflightReport, ResolvedEngine, RiskFinding, SandboxFileEntry, StagedUploadFile,
};

const WEB_UI_MODULES: &[&str] = &[
    "streamlit",
    "gradio",
    "flask",
    "fastapi",
    "uvicorn",
    "dash",
    "nicegui",
    "shiny",
    "bokeh",
    "panel",
    "tornado",
    "aiohttp",
    "http",
];

const DESKTOP_UI_MODULES: &[&str] = &[
    "tkinter",
    "customtkinter",
    "PyQt6",
    "PyQt5",
    "PySide6",
    "PySide2",
    "pygame",
    "kivy",
    "wx",
    "pyglet",
    "matplotlib",
];

const CPYTHON_COMMON_STDLIB: &[&str] = &[
    "abc", "argparse", "array", "ast", "asyncio", "base64", "bdb", "binascii", "bisect",
    "builtins", "bz2", "calendar", "cmath", "cmd", "code", "codecs", "collections", "colorsys",
    "compileall", "concurrent", "configparser", "contextlib", "contextvars", "copy", "cProfile",
    "csv", "ctypes", "curses", "dataclasses", "datetime", "dbm", "decimal", "difflib", "dis",
    "doctest", "email", "encodings", "ensurepip", "enum", "errno", "faulthandler", "fcntl",
    "filecmp", "fileinput", "fnmatch", "fractions", "ftplib", "functools", "gc", "getopt",
    "getpass", "glob", "graphlib", "gzip", "hashlib", "heapq", "hmac", "html", "http", "imaplib",
    "importlib", "inspect", "io", "ipaddress", "itertools", "json", "keyword", "linecache",
    "locale", "logging", "lzma", "mailbox", "marshal", "math", "mimetypes", "mmap",
    "modulefinder", "multiprocessing", "netrc", "numbers", "opcode", "operator", "optparse", "os",
    "pathlib", "pdb", "pickle", "pkgutil", "platform", "plistlib", "poplib", "posixpath",
    "pprint", "profile", "pstats", "pty", "py_compile", "pyclbr", "pydoc", "queue", "quopri",
    "random", "re", "readline", "reprlib", "resource", "rlcompleter", "runpy", "sched",
    "secrets", "select", "selectors", "shelve", "shlex", "shutil", "signal", "site", "smtplib",
    "socket", "socketserver", "sqlite3", "ssl", "stat", "statistics", "string", "stringprep",
    "struct", "subprocess", "symtable", "sys", "sysconfig", "syslog", "tabnanny", "tarfile",
    "telnetlib", "tempfile", "termios", "test", "textwrap", "threading", "time", "timeit",
    "tkinter", "token", "tomllib", "trace", "traceback", "tracemalloc", "tty", "turtle",
    "turtledemo", "types", "typing", "unicodedata", "unittest", "urllib", "uu", "uuid", "venv",
    "warnings", "wave", "weakref", "webbrowser", "winreg", "winsound", "wsgiref", "xml",
    "xmlrpc", "zipapp", "zipfile", "zipimport", "zlib", "zoneinfo", "__future__",
];

fn extract_python_imports(source: &str) -> Vec<String> {
    let mut modules = Vec::new();
    for raw in source.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("import ") {
            for part in rest.split(',') {
                let name = part
                    .trim()
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .split('.')
                    .next()
                    .unwrap_or("");
                if !name.is_empty() {
                    modules.push(name.to_string());
                }
            }
        } else if let Some(rest) = line.strip_prefix("from ") {
            if rest.starts_with('.') {
                continue;
            }
            let name = rest
                .split_whitespace()
                .next()
                .unwrap_or("")
                .split('.')
                .next()
                .unwrap_or("");
            if !name.is_empty() {
                modules.push(name.to_string());
            }
        }
    }
    modules
}

pub fn collect_staged_files(
    host_paths: &[String],
    uploaded_files: &[StagedUploadFile],
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut out = Vec::new();

    for path_str in host_paths {
        let p = Path::new(path_str);
        if p.is_file() {
            let name = p
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| format!("Invalid file name: {path_str}"))?;
            let bytes = fs::read(p).map_err(|e| format!("Failed to read {path_str}: {e}"))?;
            out.push((name.to_string(), bytes));
        } else if p.is_dir() {
            let base = p;
            let parent_root = base.parent().unwrap_or(base);
            for entry in WalkDir::new(base).into_iter().filter_map(Result::ok) {
                if entry.file_type().is_file() {
                    let rel = entry
                        .path()
                        .strip_prefix(parent_root)
                        .unwrap_or(entry.path())
                        .to_string_lossy()
                        .replace('\\', "/");
                    if rel.contains("/.venv/")
                        || rel.contains("/venv/")
                        || rel.contains("/.git/")
                        || rel.contains("/__pycache__/")
                        || rel.starts_with(".venv/")
                        || rel.starts_with("venv/")
                        || rel.starts_with(".git/")
                    {
                        continue;
                    }
                    let bytes = fs::read(entry.path())
                        .map_err(|e| format!("Failed to read {}: {e}", entry.path().display()))?;
                    out.push((rel, bytes));
                }
            }
        }
    }

    for up in uploaded_files {
        let clean = up.relative_path.trim_start_matches('/').replace('\\', "/");
        if !clean.is_empty() {
            if let Some(existing) = out.iter_mut().find(|(p, _)| p == &clean) {
                existing.1 = up.bytes.clone();
            } else {
                out.push((clean, up.bytes.clone()));
            }
        }
    }

    Ok(out)
}

pub fn staged_entries_preview(files: &[(String, Vec<u8>)]) -> Vec<SandboxFileEntry> {
    let mut dirs = BTreeSet::new();
    let mut entries = Vec::new();
    for (rel, bytes) in files {
        let parts: Vec<&str> = rel.split('/').collect();
        for i in 1..parts.len() {
            dirs.insert(parts[..i].join("/"));
        }
        entries.push(SandboxFileEntry {
            path: rel.clone(),
            size: bytes.len() as u64,
            is_dir: false,
            modified_at: "staged".to_string(),
            origin: "pushed".to_string(),
        });
    }
    for dir in dirs {
        entries.push(SandboxFileEntry {
            path: dir,
            size: 0,
            is_dir: true,
            modified_at: "staged".to_string(),
            origin: "pushed".to_string(),
        });
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    entries
}

fn scan_risks(files: &[(String, Vec<u8>)]) -> Vec<RiskFinding> {
    const RULES: &[(&str, &str, &str, &str)] = &[
        ("exec(", "HIGH", "Dynamic Execution", "Calls exec() on dynamic code"),
        ("eval(", "HIGH", "Dynamic Execution", "Calls eval() on dynamic expression"),
        ("marshal.loads", "HIGH", "Obfuscation", "Deserializes raw Python bytecode"),
        ("b64decode", "MEDIUM", "Obfuscation", "Decodes base64 payload"),
        ("subprocess.", "MEDIUM", "Shell / Process", "Spawns OS subprocesses"),
        ("os.system(", "HIGH", "Shell / Process", "Executes shell command via os.system"),
        ("pty.spawn", "HIGH", "Shell / Process", "Spawns interactive PTY shell"),
        ("scapy", "MEDIUM", "Raw Network", "Imports raw packet crafting/sniffing library"),
        ("socket.AF_PACKET", "HIGH", "Raw Network", "Opens Layer-2 raw packet socket"),
        (".ssh", "HIGH", "Sensitive Paths", "References SSH key directory (.ssh)"),
        (".aws", "HIGH", "Sensitive Paths", "References AWS credentials directory (.aws)"),
        ("/etc/passwd", "MEDIUM", "Sensitive Paths", "References system user database"),
        ("/etc/shadow", "HIGH", "Sensitive Paths", "References system password shadow file"),
        ("os.environ", "INFO", "Environment", "Reads environment variables"),
        ("shutil.rmtree", "MEDIUM", "Destructive FS", "Recursively deletes directory trees"),
    ];

    let mut findings = Vec::new();
    for (rel, bytes) in files {
        if !rel.ends_with(".py") {
            continue;
        }
        let Ok(src) = std::str::from_utf8(bytes) else {
            continue;
        };
        for (idx, line) in src.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with('#') {
                continue;
            }
            for &(needle, severity, category, detail) in RULES {
                if trimmed.contains(needle) {
                    findings.push(RiskFinding {
                        severity: severity.to_string(),
                        file: rel.clone(),
                        line: idx + 1,
                        category: category.to_string(),
                        detail: detail.to_string(),
                    });
                }
            }
        }
    }
    findings
}

fn contains_token(line: &str, token: &str) -> bool {
    let bytes = line.as_bytes();
    let needle = token.as_bytes();
    if needle.is_empty() || bytes.len() < needle.len() {
        return false;
    }
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    let mut start = 0;
    while let Some(pos) = line[start..].find(token) {
        let abs = start + pos;
        let left_ok = abs == 0 || !is_ident(bytes[abs - 1]);
        let right = abs + needle.len();
        let right_ok = right == bytes.len() || !is_ident(bytes[right]);
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn detect_system_packages(files: &[(String, Vec<u8>)]) -> Vec<String> {
    const CLI_TO_APT: &[(&str, &str)] = &[
        ("nmcli", "network-manager"),
        ("iwconfig", "wireless-tools"),
        ("airmon-ng", "aircrack-ng"),
        ("airodump-ng", "aircrack-ng"),
        ("ffmpeg", "ffmpeg"),
        ("ffprobe", "ffmpeg"),
        ("nmap", "nmap"),
        ("tshark", "tshark"),
        ("sqlite3", "sqlite3"),
        ("tesseract", "tesseract-ocr"),
        ("pdftoppm", "poppler-utils"),
        ("git", "git"),
        ("wget", "wget"),
    ];

    let mut pkgs = BTreeSet::new();
    for (rel, bytes) in files {
        if !rel.ends_with(".py") {
            continue;
        }
        let Ok(src) = std::str::from_utf8(bytes) else {
            continue;
        };
        for line in src.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('#') {
                continue;
            }
            for &(cli, apt_pkg) in CLI_TO_APT {
                if contains_token(trimmed, cli) {
                    pkgs.insert(apt_pkg.to_string());
                }
            }
        }
    }
    pkgs.into_iter().collect()
}

pub fn analyze_project(files: &[(String, Vec<u8>)]) -> PreflightReport {
    let mut has_requirements = false;
    let mut entry_candidates = Vec::new();
    let mut local_modules = BTreeSet::new();
    let mut imported_modules = BTreeSet::new();

    for (rel, _) in files {
        let lower = rel.to_ascii_lowercase();
        if lower == "requirements.txt"
            || lower == "pyproject.toml"
            || lower.ends_with("/requirements.txt")
        {
            has_requirements = true;
        }
        if lower.ends_with(".py") {
            if let Some(stem) = Path::new(rel).file_stem().and_then(|s| s.to_str()) {
                local_modules.insert(stem.to_string());
            }
            if let Some(top) = rel.split('/').next() {
                if !top.ends_with(".py") {
                    local_modules.insert(top.to_string());
                }
            }
            let file_name_lower = Path::new(&lower)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&lower);
            if matches!(
                file_name_lower,
                "app.py" | "main.py" | "run.py" | "server.py" | "gui.py"
            ) {
                entry_candidates.insert(0, rel.clone());
            } else {
                entry_candidates.push(rel.clone());
            }
        }
    }

    for (rel, bytes) in files {
        if rel.ends_with(".py") {
            if let Ok(src) = std::str::from_utf8(bytes) {
                for m in extract_python_imports(src) {
                    imported_modules.insert(m);
                }
            }
        }
    }

    let mut ui_kind = DetectedUiKind::None;
    let mut third_party = Vec::new();

    for module in &imported_modules {
        if DESKTOP_UI_MODULES.iter().any(|m| m.eq_ignore_ascii_case(module)) {
            ui_kind = DetectedUiKind::Desktop;
        } else if ui_kind == DetectedUiKind::None
            && WEB_UI_MODULES.iter().any(|m| m.eq_ignore_ascii_case(module))
        {
            ui_kind = DetectedUiKind::Web;
        }

        let in_stdlib = CPYTHON_COMMON_STDLIB.contains(&module.as_str());
        let in_local = local_modules.contains(module);
        if !in_stdlib && !in_local {
            third_party.push(module.clone());
        }
    }

    let risk_findings = scan_risks(files);
    let suggested_system_packages = detect_system_packages(files);
    let reason = format!(
        "Disposable Linux VM ready (requirements={}, third_party={}, os_pkgs={}, ui={:?}, risks={}).",
        has_requirements,
        third_party.len(),
        suggested_system_packages.len(),
        ui_kind,
        risk_findings.len()
    );

    PreflightReport {
        recommended_engine: ResolvedEngine::EphemeralVm,
        detected_ui_kind: ui_kind,
        entry_candidates,
        has_requirements,
        third_party_imports: third_party,
        suggested_system_packages,
        risk_findings,
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streamlit_and_requirements_detect_web_ui() {
        let files = vec![
            ("app.py".into(), b"import streamlit as st\nst.title('hi')".to_vec()),
            ("requirements.txt".into(), b"streamlit==1.40.0\n".to_vec()),
        ];
        let report = analyze_project(&files);
        assert_eq!(report.recommended_engine, ResolvedEngine::EphemeralVm);
        assert_eq!(report.detected_ui_kind, DetectedUiKind::Web);
        assert!(report.has_requirements);
        assert_eq!(report.entry_candidates.first().map(String::as_str), Some("app.py"));
    }

    #[test]
    fn tkinter_and_customtkinter_detect_desktop_ui_and_filter_stdlib() {
        let files = vec![(
            "main.py".into(),
            b"import customtkinter, platform, subprocess, threading\n".to_vec(),
        )];
        let report = analyze_project(&files);
        assert_eq!(report.recommended_engine, ResolvedEngine::EphemeralVm);
        assert_eq!(report.detected_ui_kind, DetectedUiKind::Desktop);
        assert_eq!(report.third_party_imports, vec!["customtkinter".to_string()]);
    }

    #[test]
    fn staged_entries_preview_builds_folder_hierarchy() {
        let files = vec![
            ("my_app/main.py".into(), b"print(1)".to_vec()),
            ("my_app/utils/math.py".into(), b"def add(a,b): return a+b".to_vec()),
        ];
        let entries = staged_entries_preview(&files);
        assert!(entries.iter().any(|e| e.path == "my_app" && e.is_dir));
        assert!(entries.iter().any(|e| e.path == "my_app/utils" && e.is_dir));
        assert!(entries.iter().any(|e| e.path == "my_app/utils/math.py" && !e.is_dir));
    }

    #[test]
    fn scan_risks_flags_high_and_medium_patterns() {
        let files = vec![(
            "suspect.py".into(),
            b"import os, subprocess\nsubprocess.Popen(['sh'])\neval('1+1')\nkey = open('/etc/passwd').read()\n".to_vec(),
        )];
        let report = analyze_project(&files);
        assert!(report.risk_findings.iter().any(|r| r.severity == "HIGH" && r.line == 3));
        assert!(report.risk_findings.iter().any(|r| r.severity == "MEDIUM" && r.line == 4));
        assert!(report.risk_findings.iter().any(|r| r.severity == "MEDIUM" && r.line == 2));
    }

    #[test]
    fn detect_system_packages_maps_cli_tools_to_apt() {
        let files = vec![(
            "tool.py".into(),
            b"import subprocess, socketserver, selectors, zoneinfo\nx = '123'.isdigit()\nsubprocess.run(['nmcli', 'dev'])\nsubprocess.run(['ffmpeg', '-version'])\n".to_vec(),
        )];
        let report = analyze_project(&files);
        assert!(report.suggested_system_packages.contains(&"network-manager".to_string()));
        assert!(report.suggested_system_packages.contains(&"ffmpeg".to_string()));
        assert!(!report.suggested_system_packages.contains(&"git".to_string()));
        assert!(report.third_party_imports.is_empty());
    }

    #[test]
    fn collect_staged_files_uploads_override_host_files() {
        let dir = std::env::temp_dir().join(format!("pysand-stage-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file_path = dir.join("script.py");
        std::fs::write(&file_path, b"print('original')").unwrap();

        let dir_name = dir.file_name().unwrap().to_string_lossy().to_string();
        let override_rel = format!("{dir_name}/script.py");
        let collected = collect_staged_files(
            &[dir.to_string_lossy().to_string()],
            &[crate::models::StagedUploadFile {
                relative_path: override_rel.clone(),
                bytes: b"print('edited')".to_vec(),
            }],
        )
        .unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(collected.len(), 1);
        assert_eq!(collected[0].0, override_rel);
        assert_eq!(collected[0].1, b"print('edited')");
    }
}
