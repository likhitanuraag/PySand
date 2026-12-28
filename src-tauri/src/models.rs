use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EngineMode {
    EphemeralVm,
    Docker,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ResolvedEngine {
    EphemeralVm,
    Docker,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NetworkPolicy {
    Offline,
    PackagesThenOffline,
    Allowlist,
    Online,
    HostNetwork,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DetectedUiKind {
    None,
    Web,
    Desktop,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RiskFinding {
    pub severity: String,
    pub file: String,
    pub line: usize,
    pub category: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StagedUploadFile {
    pub relative_path: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreflightReport {
    pub recommended_engine: ResolvedEngine,
    pub detected_ui_kind: DetectedUiKind,
    pub entry_candidates: Vec<String>,
    pub has_requirements: bool,
    pub third_party_imports: Vec<String>,
    pub suggested_system_packages: Vec<String>,
    pub risk_findings: Vec<RiskFinding>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreflightWithFiles {
    pub report: PreflightReport,
    pub files: Vec<SandboxFileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VmReadiness {
    pub hypervisor_available: bool,
    pub hypervisor_detail: String,
    pub image_ready: bool,
    pub image_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemCapabilities {
    pub compute_label: String,
    pub gpu_supported: bool,
    pub gpu_reason: String,
    pub host_os: String,
    pub host_arch: String,
    pub cpu_cores: usize,
    pub host_gpu_name: Option<String>,
    pub docker_installed: bool,
    pub docker_running: bool,
    pub docker_gpu_runtime: bool,
    pub qemu_available: bool,
    pub vm_image_ready: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GpuMetrics {
    pub available: bool,
    pub name: String,
    pub utilization_percent: f32,
    pub vram_used_mb: u64,
    pub vram_total_mb: u64,
    pub temperature_c: Option<f32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComputeMetrics {
    pub timestamp: String,
    pub engine: Option<ResolvedEngine>,
    pub gpu_attached: bool,
    pub cpu_percent: f32,
    pub cpu_cores: usize,
    pub ram_used_mb: u64,
    pub ram_total_mb: u64,
    pub process_count: usize,
    pub gpu: Option<GpuMetrics>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SandboxFileEntry {
    pub path: String,
    pub size: u64,
    pub is_dir: bool,
    pub modified_at: String,
    pub origin: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileContentPreview {
    pub path: String,
    pub size: u64,
    pub is_binary: bool,
    pub text_preview: Option<String>,
    pub hex_preview: String,
    #[serde(default)]
    pub content_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PacketEvent {
    pub id: u64,
    pub timestamp: String,
    pub direction: String,
    pub protocol: String,
    pub src: String,
    pub dst: String,
    pub bytes: usize,
    pub action: String,
    pub ascii_preview: String,
    pub hex_preview: String,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default, skip_serializing)]
    pub raw_frame: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpTrafficEvent {
    pub timestamp: String,
    pub scheme: String,
    pub method: String,
    pub url: String,
    pub status_code: Option<u16>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub cmdline: String,
    pub rss_kb: u64,
    pub cpu_percent: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryRegion {
    pub address_range: String,
    pub permissions: String,
    pub size_kb: u64,
    pub pathname: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemorySnapshot {
    pub timestamp: String,
    pub engine: ResolvedEngine,
    pub total_ram_mb: u64,
    pub used_ram_mb: u64,
    pub sandbox_rss_kb: u64,
    pub cpu_percent: Option<f32>,
    pub gpu: Option<GpuMetrics>,
    pub processes: Vec<ProcessInfo>,
    pub regions: Vec<MemoryRegion>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryInspectResult {
    pub pid: u32,
    pub address_range: String,
    pub bytes_read: usize,
    pub hex_dump: String,
    pub strings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryScanMatch {
    pub address_range: String,
    pub pathname: String,
    pub preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FsEvent {
    pub timestamp: String,
    pub op: String,
    pub path: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsoleLine {
    pub timestamp: String,
    pub stream: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuiWindowInfo {
    pub win_id: String,
    pub title: String,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapturedWindowEndpoint {
    pub win_id: String,
    pub vnc_ws_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TermInfo {
    pub term_id: String,
    pub title: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TermOutputEvent {
    pub term_id: String,
    pub text: String,
    pub closed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionStatus {
    pub running: bool,
    pub paused: bool,
    pub phase: String,
    pub phase_detail: String,
    pub exit_code: Option<i32>,
    pub engine: Option<ResolvedEngine>,
    pub network_policy: NetworkPolicy,
    pub network_currently_active: bool,
    pub gpu_active: bool,
    pub web_ui_port: Option<u16>,
    #[serde(default)]
    pub web_ui_ports: Vec<u16>,
    pub vnc_ws_port: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SinkholeRule {
    pub domain: String,
    pub status_code: u16,
    pub body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SandboxSnapshotInfo {
    pub id: String,
    pub label: String,
    pub timestamp: String,
    pub file_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PipPackageInfo {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SqliteTableInfo {
    pub name: String,
    pub sql: String,
    pub row_count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SqliteQueryResult {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<String>>,
    pub row_count: usize,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SqliteInspectResponse {
    pub tables: Vec<SqliteTableInfo>,
    pub result: Option<SqliteQueryResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArchiveEntryInfo {
    pub path: String,
    pub size: u64,
    pub compressed_size: u64,
    pub is_dir: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectSearchMatch {
    pub path: String,
    pub line: usize,
    pub column: usize,
    pub text: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartSandboxRequest {
    pub paths: Vec<String>,
    pub uploaded_files: Vec<StagedUploadFile>,
    pub entrypoint: String,
    pub engine_mode: EngineMode,
    pub network_policy: NetworkPolicy,
    pub ram_limit_mb: u32,
    pub enable_gpu: bool,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    #[serde(default)]
    pub python_version: String,
    #[serde(default)]
    pub system_packages: Vec<String>,
    #[serde(default)]
    pub cli_args: String,
    #[serde(default)]
    pub env_vars: Vec<(String, String)>,
    #[serde(default)]
    pub max_runtime_sec: u32,
    #[serde(default)]
    pub enable_https_decrypt: bool,
    #[serde(default)]
    pub enable_honeypot: bool,
    #[serde(default)]
    pub sinkhole_rules: Vec<SinkholeRule>,
    #[serde(default)]
    pub extra_pip_packages: Vec<String>,
    #[serde(default)]
    pub pysexe_capsule_path: Option<String>,
    #[serde(default)]
    pub use_bundled_venv: bool,
    #[serde(default)]
    pub use_bundled_vm: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RerunSandboxRequest {
    pub entrypoint: String,
    pub network_policy: NetworkPolicy,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    #[serde(default)]
    pub python_version: String,
    #[serde(default)]
    pub system_packages: Vec<String>,
    #[serde(default)]
    pub cli_args: String,
    #[serde(default)]
    pub env_vars: Vec<(String, String)>,
    #[serde(default)]
    pub max_runtime_sec: u32,
    #[serde(default)]
    pub enable_https_decrypt: bool,
    #[serde(default)]
    pub enable_honeypot: bool,
    #[serde(default)]
    pub sinkhole_rules: Vec<SinkholeRule>,
    #[serde(default)]
    pub extra_pip_packages: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PushFilesRequest {
    pub paths: Vec<String>,
    pub uploaded_files: Vec<StagedUploadFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PysexeConfig {
    pub entrypoint: String,
    pub engine_mode: EngineMode,
    pub network_policy: NetworkPolicy,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    pub ram_limit_mb: u32,
    pub enable_gpu: bool,
    #[serde(default)]
    pub python_version: String,
    #[serde(default)]
    pub system_packages: Vec<String>,
    #[serde(default)]
    pub cli_args: String,
    #[serde(default)]
    pub env_vars: Vec<(String, String)>,
    #[serde(default)]
    pub max_runtime_sec: u32,
    #[serde(default)]
    pub enable_https_decrypt: bool,
    #[serde(default)]
    pub enable_honeypot: bool,
    #[serde(default)]
    pub sinkhole_rules: Vec<SinkholeRule>,
    #[serde(default)]
    pub installed_pip_packages: Vec<String>,
    #[serde(default)]
    pub ui_theme_id: String,
    #[serde(default)]
    pub auto_run_on_open: bool,
    #[serde(default)]
    pub retain_full_logs: bool,
    #[serde(default)]
    pub include_venv: bool,
    #[serde(default)]
    pub include_vm_image: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PysexeStateSnapshot {
    #[serde(default)]
    pub file_origins: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub console_lines: Vec<ConsoleLine>,
    #[serde(default)]
    pub fs_events: Vec<FsEvent>,
    #[serde(default)]
    pub packets: Vec<PacketEvent>,
    #[serde(default)]
    pub http_events: Vec<HttpTrafficEvent>,
    #[serde(default)]
    pub metrics_history: Vec<ComputeMetrics>,
    #[serde(default)]
    pub memory_snapshot: Option<MemorySnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PysexeRevision {
    pub id: String,
    pub timestamp: String,
    pub note: String,
    pub file_count: usize,
    pub pip_count: usize,
    pub raw_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PysexeSnapshotEntry {
    pub id: String,
    pub label: String,
    pub timestamp: String,
    pub file_count: usize,
    pub compressed_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PysexeManifest {
    pub format_version: u32,
    pub pysand_app_version: String,
    pub name: String,
    pub created_at: String,
    pub updated_at: String,
    pub config: PysexeConfig,
    pub state: PysexeStateSnapshot,
    #[serde(default)]
    pub revisions: Vec<PysexeRevision>,
    #[serde(default)]
    pub snapshots: Vec<PysexeSnapshotEntry>,
    #[serde(default)]
    pub has_bundled_venv: bool,
    #[serde(default)]
    pub bundled_venv_bytes: u64,
    #[serde(default)]
    pub has_bundled_vm: bool,
    #[serde(default)]
    pub bundled_vm_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PysexeSaveResult {
    pub capsule_path: String,
    pub file_count: usize,
    pub skipped_bloat_count: usize,
    pub raw_bytes: u64,
    pub compressed_bytes: u64,
    pub manifest: PysexeManifest,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PysexeLoadResponse {
    pub capsule_path: String,
    pub compressed_bytes: u64,
    pub raw_bytes: u64,
    pub manifest: PysexeManifest,
    pub preflight: PreflightReport,
    pub entries: Vec<SandboxFileEntry>,
    pub uploaded_files: Vec<StagedUploadFile>,
}

#[cfg(test)]
mod tests {
    use super::PacketEvent;

    #[test]
    fn packet_event_deserializes_without_raw_frame() {
        let payload = serde_json::json!({
            "id": 42,
            "timestamp": "12:00:00",
            "direction": "OUT",
            "protocol": "TCP",
            "src": "10.0.2.15:54321",
            "dst": "10.0.2.2:8765",
            "bytes": 128,
            "action": "ALLOWED",
            "asciiPreview": "GET /scan HTTP/1.1",
            "hexPreview": "47 45 54 20",
            "domain": "host.pysand.internal",
            "url": "http://host.pysand.internal:8765/scan"
        });
        let pkt: PacketEvent = serde_json::from_value(payload).expect("PacketEvent should deserialize");
        assert_eq!(pkt.id, 42);
        assert_eq!(pkt.domain.as_deref(), Some("host.pysand.internal"));
        assert!(pkt.raw_frame.is_empty());
    }
}
