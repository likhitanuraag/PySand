use std::{
    collections::BTreeMap,
    fs,
    io::{self, Cursor, Read, Write},
    path::{Path, PathBuf},
};

use chrono::Utc;
use zip::{CompressionMethod, ZipArchive, ZipWriter, write::SimpleFileOptions};

use crate::{
    inspector::{analyze_project, staged_entries_preview},
    models::{
        PysexeConfig, PysexeLoadResponse, PysexeManifest, PysexeRevision, PysexeSaveResult,
        PysexeSnapshotEntry, PysexeStateSnapshot, SandboxFileEntry, StagedUploadFile,
    },
};

const MANIFEST_ENTRY: &str = "pysand.manifest.json";
const WORKSPACE_PREFIX: &str = "workspace/";
const SNAPSHOTS_PREFIX: &str = "snapshots/";
const RUNTIME_VENV_ENTRY: &str = "runtime/venv.tar.gz";
const RUNTIME_VM_ROOTFS_ENTRY: &str = "runtime/vm-image/rootfs.qcow2";
const RUNTIME_VM_SEED_ENTRY: &str = "runtime/vm-image/seed.iso";
const MAX_SINGLE_FILE_BYTES: usize = 50 * 1024 * 1024;

#[derive(Debug, Clone, Default)]
pub struct PysexeRuntimeBundle {
    pub venv_tar_gz_path: Option<PathBuf>,
    pub vm_image_dir: Option<PathBuf>,
    pub include_venv: bool,
    pub include_vm_image: bool,
}

/// Returns true for virtualenv, cache, VCS, and temporary sandbox files that must never bloat `.pysexe`.
pub fn is_pysexe_bloat_path(rel_path: &str) -> bool {
    let normalized = rel_path.trim_start_matches('/').replace('\\', "/");
    if normalized.is_empty() {
        return true;
    }
    let parts: Vec<&str> = normalized.split('/').collect();
    for seg in &parts {
        if matches!(
            *seg,
            ".venv"
                | "venv"
                | "env"
                | "__pycache__"
                | ".pytest_cache"
                | ".mypy_cache"
                | ".ruff_cache"
                | "node_modules"
                | ".git"
                | ".hg"
                | ".svn"
                | "dist"
                | "target"
        ) {
            return true;
        }
    }
    let file_name = parts.last().copied().unwrap_or("");
    file_name.ends_with(".pyc")
        || file_name.ends_with(".pyo")
        || matches!(
            file_name,
            ".DS_Store"
                | "Thumbs.db"
                | ".pysand-req-sig"
                | ".pysand-requirements.txt"
                | ".pysand-bundled-venv"
                | "new_agent.py"
        )
}

fn filter_compact_files(files: Vec<(String, Vec<u8>)>) -> Result<(Vec<(String, Vec<u8>)>, usize, u64), String> {
    let mut kept = Vec::new();
    let mut skipped = 0usize;
    let mut raw_bytes = 0u64;

    for (rel, bytes) in files {
        let clean = rel.trim_start_matches('/').replace('\\', "/");
        if is_pysexe_bloat_path(&clean) {
            skipped += 1;
            continue;
        }
        if bytes.len() > MAX_SINGLE_FILE_BYTES {
            return Err(format!(
                "File '{}' ({:.1} MB) exceeds the 50 MB single-asset cap for compact .pysexe workspace files.",
                clean,
                bytes.len() as f64 / (1024.0 * 1024.0)
            ));
        }
        raw_bytes += bytes.len() as u64;
        kept.push((clean, bytes));
    }

    Ok((kept, skipped, raw_bytes))
}

fn deflate_options() -> SimpleFileOptions {
    SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .compression_level(Some(6))
}

fn stored_large_options() -> SimpleFileOptions {
    SimpleFileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .large_file(true)
}

fn pack_inner_snapshot_zip(files: &[(String, Vec<u8>)]) -> Result<Vec<u8>, String> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut buf);
        let opts = deflate_options();
        for (rel, bytes) in files {
            zw.start_file(rel, opts)
                .map_err(|e| format!("Failed writing snapshot entry {rel}: {e}"))?;
            zw.write_all(bytes)
                .map_err(|e| format!("Failed writing snapshot bytes {rel}: {e}"))?;
        }
        zw.finish()
            .map_err(|e| format!("Failed finalizing snapshot zip: {e}"))?;
    }
    Ok(buf.into_inner())
}

fn write_pysexe_archive_with_runtime(
    dest_path: &Path,
    manifest: &mut PysexeManifest,
    workspace_files: &[(String, Vec<u8>)],
    preserved_snapshot_blobs: &BTreeMap<String, Vec<u8>>,
    runtime: &PysexeRuntimeBundle,
    source_capsule_for_preserve: Option<&Path>,
) -> Result<u64, String> {
    if let Some(parent) = dest_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed creating folder {}: {e}", parent.display()))?;
    }

    let tmp_path = dest_path.with_extension("pysexe.tmp");
    let mut src_archive = if let Some(src_p) = source_capsule_for_preserve {
        Some(
            ZipArchive::new(
                fs::File::open(src_p)
                    .map_err(|e| format!("Failed opening source capsule {}: {e}", src_p.display()))?,
            )
            .map_err(|e| format!("Invalid source capsule {}: {e}", src_p.display()))?,
        )
    } else {
        None
    };

    manifest.has_bundled_venv = false;
    manifest.bundled_venv_bytes = 0;
    manifest.has_bundled_vm = false;
    manifest.bundled_vm_bytes = 0;

    if runtime.include_venv {
        if let Some(ref p) = runtime.venv_tar_gz_path
            && p.is_file()
        {
            manifest.has_bundled_venv = true;
            manifest.bundled_venv_bytes = fs::metadata(p).map(|m| m.len()).unwrap_or(0);
        } else if let Some(ref mut arch) = src_archive
            && let Ok(e) = arch.by_name(RUNTIME_VENV_ENTRY)
        {
            manifest.has_bundled_venv = true;
            manifest.bundled_venv_bytes = e.size();
        }
    }

    if runtime.include_vm_image {
        if let Some(ref vm_dir) = runtime.vm_image_dir
            && vm_dir.join("rootfs.qcow2").is_file()
        {
            manifest.has_bundled_vm = true;
            manifest.bundled_vm_bytes = fs::metadata(vm_dir.join("rootfs.qcow2"))
                .map(|m| m.len())
                .unwrap_or(0);
        } else if let Some(ref mut arch) = src_archive
            && let Ok(e) = arch.by_name(RUNTIME_VM_ROOTFS_ENTRY)
        {
            manifest.has_bundled_vm = true;
            manifest.bundled_vm_bytes = e.size();
        }
    }

    {
        let file = fs::File::create(&tmp_path)
            .map_err(|e| format!("Failed to create {}: {e}", dest_path.display()))?;
        let mut zw = ZipWriter::new(file);
        let opts = deflate_options();
        let stored_opts = stored_large_options();

        let manifest_json = serde_json::to_vec_pretty(manifest)
            .map_err(|e| format!("Failed serializing .pysexe manifest: {e}"))?;
        zw.start_file(MANIFEST_ENTRY, opts)
            .map_err(|e| format!("Failed writing manifest entry: {e}"))?;
        zw.write_all(&manifest_json)
            .map_err(|e| format!("Failed writing manifest payload: {e}"))?;

        for (rel, bytes) in workspace_files {
            let entry_name = format!("{WORKSPACE_PREFIX}{rel}");
            zw.start_file(&entry_name, opts)
                .map_err(|e| format!("Failed adding {entry_name} to .pysexe: {e}"))?;
            zw.write_all(bytes)
                .map_err(|e| format!("Failed writing {entry_name} to .pysexe: {e}"))?;
        }

        for (snap_entry, blob) in preserved_snapshot_blobs {
            zw.start_file(snap_entry, opts)
                .map_err(|e| format!("Failed writing snapshot blob {snap_entry}: {e}"))?;
            zw.write_all(blob)
                .map_err(|e| format!("Failed writing snapshot payload {snap_entry}: {e}"))?;
        }

        // Stream optional .venv tar.gz cleanly without loading into RAM
        if runtime.include_venv {
            if let Some(ref p) = runtime.venv_tar_gz_path
                && p.is_file()
            {
                let mut f = fs::File::open(p)
                    .map_err(|e| format!("Failed opening temp venv archive: {e}"))?;
                zw.start_file(RUNTIME_VENV_ENTRY, stored_opts)
                    .map_err(|e| format!("Failed adding runtime .venv: {e}"))?;
                io::copy(&mut f, &mut zw)
                    .map_err(|e| format!("Failed streaming runtime .venv into .pysexe: {e}"))?;
            } else if let Some(ref mut arch) = src_archive
                && let Ok(mut entry) = arch.by_name(RUNTIME_VENV_ENTRY)
            {
                zw.start_file(RUNTIME_VENV_ENTRY, stored_opts)
                    .map_err(|e| format!("Failed copying preserved .venv: {e}"))?;
                io::copy(&mut entry, &mut zw)
                    .map_err(|e| format!("Failed streaming preserved .venv: {e}"))?;
            }
        }

        // Stream optional Linux VM rootfs.qcow2 (+ seed.iso) directly using Zip64 Stored
        if runtime.include_vm_image {
            if let Some(ref vm_dir) = runtime.vm_image_dir
                && vm_dir.join("rootfs.qcow2").is_file()
            {
                let mut rootfs_f = fs::File::open(vm_dir.join("rootfs.qcow2"))
                    .map_err(|e| format!("Failed opening rootfs.qcow2: {e}"))?;
                zw.start_file(RUNTIME_VM_ROOTFS_ENTRY, stored_opts)
                    .map_err(|e| format!("Failed adding VM rootfs.qcow2: {e}"))?;
                io::copy(&mut rootfs_f, &mut zw)
                    .map_err(|e| format!("Failed streaming VM rootfs.qcow2: {e}"))?;

                let seed_p = vm_dir.join("seed.iso");
                if seed_p.is_file() {
                    let mut seed_f = fs::File::open(&seed_p)
                        .map_err(|e| format!("Failed opening seed.iso: {e}"))?;
                    zw.start_file(RUNTIME_VM_SEED_ENTRY, stored_opts)
                        .map_err(|e| format!("Failed adding VM seed.iso: {e}"))?;
                    io::copy(&mut seed_f, &mut zw)
                        .map_err(|e| format!("Failed streaming VM seed.iso: {e}"))?;
                }
            } else if let Some(ref mut arch) = src_archive {
                if let Ok(mut entry) = arch.by_name(RUNTIME_VM_ROOTFS_ENTRY) {
                    zw.start_file(RUNTIME_VM_ROOTFS_ENTRY, stored_opts)
                        .map_err(|e| format!("Failed preserving VM rootfs.qcow2: {e}"))?;
                    io::copy(&mut entry, &mut zw)
                        .map_err(|e| format!("Failed streaming preserved VM rootfs.qcow2: {e}"))?;
                }
                if let Ok(mut entry) = arch.by_name(RUNTIME_VM_SEED_ENTRY) {
                    zw.start_file(RUNTIME_VM_SEED_ENTRY, stored_opts)
                        .map_err(|e| format!("Failed preserving VM seed.iso: {e}"))?;
                    io::copy(&mut entry, &mut zw)
                        .map_err(|e| format!("Failed streaming preserved VM seed.iso: {e}"))?;
                }
            }
        }

        zw.finish()
            .map_err(|e| format!("Failed finalizing .pysexe archive: {e}"))?;
    }

    drop(src_archive);
    fs::rename(&tmp_path, dest_path)
        .map_err(|e| format!("Failed finalizing {}: {e}", dest_path.display()))?;
    let meta = fs::metadata(dest_path)
        .map_err(|e| format!("Failed reading metadata for {}: {e}", dest_path.display()))?;
    Ok(meta.len())
}

pub fn create_pysexe_file(
    dest_path: &Path,
    name: String,
    config: PysexeConfig,
    state: PysexeStateSnapshot,
    files: Vec<(String, Vec<u8>)>,
    revision_note: String,
    save_snapshot_label: Option<String>,
    runtime: &PysexeRuntimeBundle,
) -> Result<PysexeSaveResult, String> {
    let (kept_files, skipped_bloat_count, raw_bytes) = filter_compact_files(files)?;
    let now = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let rev_id = format!("rev-{}", Utc::now().timestamp_millis());

    let mut snapshots = Vec::new();
    let mut snapshot_blobs = BTreeMap::new();
    if let Some(label) = save_snapshot_label.filter(|l| !l.trim().is_empty()) {
        let snap_id = format!("snap-{}", Utc::now().timestamp_millis());
        let blob = pack_inner_snapshot_zip(&kept_files)?;
        let entry_path = format!("{SNAPSHOTS_PREFIX}{snap_id}.zip");
        snapshots.push(PysexeSnapshotEntry {
            id: snap_id,
            label: label.trim().to_string(),
            timestamp: Utc::now().format("%H:%M:%S").to_string(),
            file_count: kept_files.len(),
            compressed_bytes: blob.len() as u64,
        });
        snapshot_blobs.insert(entry_path, blob);
    }

    let mut manifest = PysexeManifest {
        format_version: 1,
        pysand_app_version: env!("CARGO_PKG_VERSION").to_string(),
        name,
        created_at: now.clone(),
        updated_at: now.clone(),
        state,
        revisions: vec![PysexeRevision {
            id: rev_id,
            timestamp: now,
            note: if revision_note.trim().is_empty() {
                "Initial .pysexe capsule created".to_string()
            } else {
                revision_note.trim().to_string()
            },
            file_count: kept_files.len(),
            pip_count: config.installed_pip_packages.len(),
            raw_bytes,
        }],
        snapshots,
        has_bundled_venv: false,
        bundled_venv_bytes: 0,
        has_bundled_vm: false,
        bundled_vm_bytes: 0,
        config,
    };

    let compressed_bytes = write_pysexe_archive_with_runtime(
        dest_path,
        &mut manifest,
        &kept_files,
        &snapshot_blobs,
        runtime,
        None,
    )?;
    Ok(PysexeSaveResult {
        capsule_path: dest_path.to_string_lossy().to_string(),
        file_count: kept_files.len(),
        skipped_bloat_count,
        raw_bytes,
        compressed_bytes,
        manifest,
    })
}

pub fn update_pysexe_file(
    capsule_path: &Path,
    config: PysexeConfig,
    state: PysexeStateSnapshot,
    files: Vec<(String, Vec<u8>)>,
    revision_note: String,
    save_snapshot_label: Option<String>,
    runtime: &PysexeRuntimeBundle,
) -> Result<PysexeSaveResult, String> {
    if !capsule_path.exists() {
        let name = capsule_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("capsule")
            .to_string();
        return create_pysexe_file(
            capsule_path,
            name,
            config,
            state,
            files,
            revision_note,
            save_snapshot_label,
            runtime,
        );
    }

    let existing_file = fs::File::open(capsule_path)
        .map_err(|e| format!("Failed opening {}: {e}", capsule_path.display()))?;
    let mut archive = ZipArchive::new(existing_file)
        .map_err(|e| format!("Invalid .pysexe capsule {}: {e}", capsule_path.display()))?;

    let mut old_manifest: PysexeManifest = {
        let mf = archive
            .by_name(MANIFEST_ENTRY)
            .map_err(|_| "Capsule is missing pysand.manifest.json".to_string())?;
        serde_json::from_reader(mf).map_err(|e| format!("Corrupt capsule manifest: {e}"))?
    };

    let mut snapshot_blobs = BTreeMap::new();
    for idx in 0..archive.len() {
        let mut entry = archive
            .by_index(idx)
            .map_err(|e| format!("Failed reading archive index {idx}: {e}"))?;
        let name = entry.name().to_string();
        if name.starts_with(SNAPSHOTS_PREFIX) && name.ends_with(".zip") {
            let mut buf = Vec::new();
            entry
                .read_to_end(&mut buf)
                .map_err(|e| format!("Failed reading existing snapshot {name}: {e}"))?;
            snapshot_blobs.insert(name, buf);
        }
    }
    drop(archive);

    let (kept_files, skipped_bloat_count, raw_bytes) = filter_compact_files(files)?;
    let now = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();

    if let Some(label) = save_snapshot_label.filter(|l| !l.trim().is_empty()) {
        let snap_id = format!("snap-{}", Utc::now().timestamp_millis());
        let blob = pack_inner_snapshot_zip(&kept_files)?;
        let entry_path = format!("{SNAPSHOTS_PREFIX}{snap_id}.zip");
        old_manifest.snapshots.push(PysexeSnapshotEntry {
            id: snap_id,
            label: label.trim().to_string(),
            timestamp: Utc::now().format("%H:%M:%S").to_string(),
            file_count: kept_files.len(),
            compressed_bytes: blob.len() as u64,
        });
        snapshot_blobs.insert(entry_path, blob);
    }

    old_manifest.updated_at = now.clone();
    old_manifest.config = config.clone();
    old_manifest.state = state;
    old_manifest.revisions.push(PysexeRevision {
        id: format!("rev-{}", Utc::now().timestamp_millis()),
        timestamp: now,
        note: if revision_note.trim().is_empty() {
            "Updated workspace, state & config".to_string()
        } else {
            revision_note.trim().to_string()
        },
        file_count: kept_files.len(),
        pip_count: config.installed_pip_packages.len(),
        raw_bytes,
    });
    if old_manifest.revisions.len() > 40 {
        let excess = old_manifest.revisions.len() - 40;
        old_manifest.revisions.drain(0..excess);
    }

    let compressed_bytes = write_pysexe_archive_with_runtime(
        capsule_path,
        &mut old_manifest,
        &kept_files,
        &snapshot_blobs,
        runtime,
        Some(capsule_path),
    )?;
    Ok(PysexeSaveResult {
        capsule_path: capsule_path.to_string_lossy().to_string(),
        file_count: kept_files.len(),
        skipped_bloat_count,
        raw_bytes,
        compressed_bytes,
        manifest: old_manifest,
    })
}

fn build_load_response(
    capsule_path: &Path,
    compressed_bytes: u64,
    manifest: PysexeManifest,
    files: Vec<(String, Vec<u8>)>,
) -> PysexeLoadResponse {
    let raw_bytes: u64 = files.iter().map(|(_, b)| b.len() as u64).sum();
    let preflight = analyze_project(&files);
    let mut entries: Vec<SandboxFileEntry> = staged_entries_preview(&files);
    for entry in &mut entries {
        if !entry.is_dir
            && let Some(orig) = manifest.state.file_origins.get(&entry.path)
        {
            entry.origin = orig.clone();
        }
    }
    let uploaded_files = files
        .into_iter()
        .map(|(relative_path, bytes)| StagedUploadFile {
            relative_path,
            bytes,
        })
        .collect();

    PysexeLoadResponse {
        capsule_path: capsule_path.to_string_lossy().to_string(),
        compressed_bytes,
        raw_bytes,
        manifest,
        preflight,
        entries,
        uploaded_files,
    }
}

pub fn load_pysexe_file(capsule_path: &Path) -> Result<PysexeLoadResponse, String> {
    let compressed_bytes = fs::metadata(capsule_path)
        .map_err(|e| format!("Failed accessing {}: {e}", capsule_path.display()))?
        .len();
    let file = fs::File::open(capsule_path)
        .map_err(|e| format!("Failed opening {}: {e}", capsule_path.display()))?;
    let mut archive = ZipArchive::new(file)
        .map_err(|e| format!("Invalid .pysexe file {}: {e}", capsule_path.display()))?;

    let mut manifest: PysexeManifest = {
        let mf = archive
            .by_name(MANIFEST_ENTRY)
            .map_err(|_| "Not a valid PySand .pysexe capsule (missing manifest).".to_string())?;
        serde_json::from_reader(mf).map_err(|e| format!("Invalid .pysexe manifest JSON: {e}"))?
    };

    if let Ok(e) = archive.by_name(RUNTIME_VENV_ENTRY) {
        manifest.has_bundled_venv = true;
        manifest.bundled_venv_bytes = e.size();
    }
    if let Ok(e) = archive.by_name(RUNTIME_VM_ROOTFS_ENTRY) {
        manifest.has_bundled_vm = true;
        manifest.bundled_vm_bytes = e.size();
    }

    let mut files = Vec::new();
    for idx in 0..archive.len() {
        let mut entry = archive
            .by_index(idx)
            .map_err(|e| format!("Failed reading capsule entry {idx}: {e}"))?;
        if entry.is_dir() {
            continue;
        }
        let name = entry.name().to_string();
        if let Some(rel) = name.strip_prefix(WORKSPACE_PREFIX) {
            let clean = rel.trim_start_matches('/').replace('\\', "/");
            if clean.is_empty() || clean.contains("..") {
                continue;
            }
            let mut buf = Vec::with_capacity(entry.size() as usize);
            entry
                .read_to_end(&mut buf)
                .map_err(|e| format!("Failed reading {clean} from capsule: {e}"))?;
            files.push((clean, buf));
        }
    }

    Ok(build_load_response(capsule_path, compressed_bytes, manifest, files))
}

pub fn restore_pysexe_snapshot(
    capsule_path: &Path,
    snapshot_id: &str,
) -> Result<PysexeLoadResponse, String> {
    let compressed_bytes = fs::metadata(capsule_path)
        .map_err(|e| format!("Failed accessing {}: {e}", capsule_path.display()))?
        .len();
    let file = fs::File::open(capsule_path)
        .map_err(|e| format!("Failed opening {}: {e}", capsule_path.display()))?;
    let mut archive = ZipArchive::new(file)
        .map_err(|e| format!("Invalid .pysexe file {}: {e}", capsule_path.display()))?;

    let mut manifest: PysexeManifest = {
        let mf = archive
            .by_name(MANIFEST_ENTRY)
            .map_err(|_| "Missing manifest in .pysexe capsule.".to_string())?;
        serde_json::from_reader(mf).map_err(|e| format!("Invalid manifest JSON: {e}"))?
    };

    if let Ok(e) = archive.by_name(RUNTIME_VENV_ENTRY) {
        manifest.has_bundled_venv = true;
        manifest.bundled_venv_bytes = e.size();
    }
    if let Ok(e) = archive.by_name(RUNTIME_VM_ROOTFS_ENTRY) {
        manifest.has_bundled_vm = true;
        manifest.bundled_vm_bytes = e.size();
    }

    let snap_zip_name = format!("{SNAPSHOTS_PREFIX}{snapshot_id}.zip");
    let mut snap_bytes = Vec::new();
    {
        let mut snap_entry = archive
            .by_name(&snap_zip_name)
            .map_err(|_| format!("Snapshot {snapshot_id} not found inside .pysexe capsule"))?;
        snap_entry
            .read_to_end(&mut snap_bytes)
            .map_err(|e| format!("Failed reading snapshot bytes: {e}"))?;
    }

    let mut snap_archive = ZipArchive::new(Cursor::new(snap_bytes))
        .map_err(|e| format!("Corrupt embedded snapshot zip: {e}"))?;
    let mut files = Vec::new();
    for idx in 0..snap_archive.len() {
        let mut entry = snap_archive
            .by_index(idx)
            .map_err(|e| format!("Failed reading snapshot entry {idx}: {e}"))?;
        if entry.is_dir() {
            continue;
        }
        let clean = entry.name().trim_start_matches('/').replace('\\', "/");
        if clean.is_empty() || clean.contains("..") {
            continue;
        }
        let mut buf = Vec::with_capacity(entry.size() as usize);
        entry
            .read_to_end(&mut buf)
            .map_err(|e| format!("Failed extracting {clean} from snapshot: {e}"))?;
        files.push((clean, buf));
    }

    Ok(build_load_response(capsule_path, compressed_bytes, manifest, files))
}

pub fn extract_bundled_venv_to_temp(capsule_path: &Path) -> Result<Option<PathBuf>, String> {
    let file = fs::File::open(capsule_path)
        .map_err(|e| format!("Failed opening {}: {e}", capsule_path.display()))?;
    let mut archive = ZipArchive::new(file)
        .map_err(|e| format!("Invalid .pysexe file {}: {e}", capsule_path.display()))?;
    let Ok(mut entry) = archive.by_name(RUNTIME_VENV_ENTRY) else {
        return Ok(None);
    };
    let tmp = std::env::temp_dir().join(format!(
        "pysand-cap-venv-{}-{}.tar.gz",
        std::process::id(),
        Utc::now().timestamp_millis()
    ));
    let mut out = fs::File::create(&tmp)
        .map_err(|e| format!("Failed creating temp venv file: {e}"))?;
    io::copy(&mut entry, &mut out)
        .map_err(|e| format!("Failed extracting bundled .venv: {e}"))?;
    Ok(Some(tmp))
}

pub fn extract_bundled_vm_to_temp(capsule_path: &Path) -> Result<Option<PathBuf>, String> {
    let file = fs::File::open(capsule_path)
        .map_err(|e| format!("Failed opening {}: {e}", capsule_path.display()))?;
    let mut archive = ZipArchive::new(file)
        .map_err(|e| format!("Invalid .pysexe file {}: {e}", capsule_path.display()))?;
    if archive.by_name(RUNTIME_VM_ROOTFS_ENTRY).is_err() {
        return Ok(None);
    }
    let tmp_dir = std::env::temp_dir().join(format!(
        "pysand-cap-vm-{}-{}",
        std::process::id(),
        Utc::now().timestamp_millis()
    ));
    fs::create_dir_all(&tmp_dir)
        .map_err(|e| format!("Failed creating temp VM dir: {e}"))?;

    {
        let mut rootfs_entry = archive
            .by_name(RUNTIME_VM_ROOTFS_ENTRY)
            .map_err(|e| format!("Failed locating bundled rootfs.qcow2: {e}"))?;
        let mut out = fs::File::create(tmp_dir.join("rootfs.qcow2"))
            .map_err(|e| format!("Failed writing temp rootfs.qcow2: {e}"))?;
        io::copy(&mut rootfs_entry, &mut out)
            .map_err(|e| format!("Failed extracting bundled rootfs.qcow2: {e}"))?;
    }
    if let Ok(mut seed_entry) = archive.by_name(RUNTIME_VM_SEED_ENTRY) {
        let mut out = fs::File::create(tmp_dir.join("seed.iso"))
            .map_err(|e| format!("Failed writing temp seed.iso: {e}"))?;
        io::copy(&mut seed_entry, &mut out)
            .map_err(|e| format!("Failed extracting bundled seed.iso: {e}"))?;
    }
    Ok(Some(tmp_dir))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{EngineMode, NetworkPolicy, PacketEvent};

    fn sample_config() -> PysexeConfig {
        PysexeConfig {
            entrypoint: "main.py".to_string(),
            engine_mode: EngineMode::EphemeralVm,
            network_policy: NetworkPolicy::PackagesThenOffline,
            allowed_domains: vec![],
            ram_limit_mb: 512,
            enable_gpu: false,
            python_version: "system".to_string(),
            system_packages: vec![],
            cli_args: "--demo".to_string(),
            env_vars: vec![("MODE".to_string(), "test".to_string())],
            max_runtime_sec: 0,
            enable_https_decrypt: false,
            enable_honeypot: true,
            sinkhole_rules: vec![],
            installed_pip_packages: vec!["requests==2.32.3".to_string()],
            ui_theme_id: "midnight".to_string(),
            auto_run_on_open: false,
            retain_full_logs: true,
            include_venv: true,
            include_vm_image: true,
        }
    }

    #[test]
    fn pysexe_skips_bloat_compresses_and_supports_updates_and_snapshots() {
        let dir = std::env::temp_dir().join(format!("pysand-pysexe-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let capsule = dir.join("demo.pysexe");

        let fake_venv = dir.join("venv.tar.gz");
        fs::write(&fake_venv, b"FAKE_TAR_GZ_VENV").unwrap();
        let fake_vm_dir = dir.join("vm-dir");
        fs::create_dir_all(&fake_vm_dir).unwrap();
        fs::write(fake_vm_dir.join("rootfs.qcow2"), b"FAKE_QCOW2_IMAGE").unwrap();

        let repeated_code = "print('hello pysand')\n".repeat(400);
        let files = vec![
            ("main.py".to_string(), repeated_code.as_bytes().to_vec()),
            ("app/.venv/lib/python3.11/huge.py".to_string(), vec![b'x'; 10000]),
            ("app/__pycache__/main.cpython-311.pyc".to_string(), vec![0; 5000]),
            (".git/index".to_string(), vec![1; 4096]),
        ];

        let mut origins = BTreeMap::new();
        origins.insert("main.py".to_string(), "created".to_string());
        let saved = create_pysexe_file(
            &capsule,
            "Demo Capsule".to_string(),
            sample_config(),
            PysexeStateSnapshot {
                file_origins: origins,
                console_lines: vec![],
                fs_events: vec![],
                packets: vec![PacketEvent {
                    id: 1,
                    timestamp: "12:00:00".to_string(),
                    direction: "OUT".to_string(),
                    protocol: "TCP".to_string(),
                    src: "10.0.2.15:1000".to_string(),
                    dst: "1.1.1.1:443".to_string(),
                    bytes: 64,
                    action: "BLOCKED".to_string(),
                    ascii_preview: String::new(),
                    hex_preview: String::new(),
                    domain: Some("example.com".to_string()),
                    url: None,
                    raw_frame: vec![],
                }],
                http_events: vec![],
                metrics_history: vec![],
                memory_snapshot: None,
            },
            files,
            "initial save".to_string(),
            Some("v1-ckpt".to_string()),
            &PysexeRuntimeBundle {
                venv_tar_gz_path: Some(fake_venv),
                vm_image_dir: Some(fake_vm_dir),
                include_venv: true,
                include_vm_image: true,
            },
        )
        .unwrap();

        assert_eq!(saved.file_count, 1);
        assert_eq!(saved.skipped_bloat_count, 3);
        assert!(saved.manifest.has_bundled_venv);
        assert!(saved.manifest.has_bundled_vm);
        assert_eq!(saved.manifest.snapshots.len(), 1);

        let updated = update_pysexe_file(
            &capsule,
            sample_config(),
            PysexeStateSnapshot::default(),
            vec![("main.py".to_string(), b"print('v2')\n".to_vec())],
            "edited main.py".to_string(),
            None,
            &PysexeRuntimeBundle {
                venv_tar_gz_path: None,
                vm_image_dir: None,
                include_venv: true,
                include_vm_image: true,
            },
        )
        .unwrap();
        assert_eq!(updated.manifest.revisions.len(), 2);
        assert!(updated.manifest.has_bundled_venv);
        assert!(updated.manifest.has_bundled_vm);

        let loaded = load_pysexe_file(&capsule).unwrap();
        assert_eq!(loaded.uploaded_files.len(), 1);
        assert_eq!(loaded.uploaded_files[0].bytes, b"print('v2')\n");
        assert!(loaded.manifest.has_bundled_venv);
        assert!(loaded.manifest.has_bundled_vm);

        let extracted_venv = extract_bundled_venv_to_temp(&capsule).unwrap().unwrap();
        assert_eq!(fs::read(&extracted_venv).unwrap(), b"FAKE_TAR_GZ_VENV");
        let _ = fs::remove_file(&extracted_venv);

        let extracted_vm = extract_bundled_vm_to_temp(&capsule).unwrap().unwrap();
        assert_eq!(fs::read(extracted_vm.join("rootfs.qcow2")).unwrap(), b"FAKE_QCOW2_IMAGE");
        let _ = fs::remove_dir_all(&extracted_vm);

        let snap_id = loaded.manifest.snapshots[0].id.clone();
        let restored = restore_pysexe_snapshot(&capsule, &snap_id).unwrap();
        assert_eq!(restored.uploaded_files[0].bytes, repeated_code.as_bytes());

        let _ = fs::remove_dir_all(&dir);
    }
}
