#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod capabilities;
mod commands;
mod engine;
mod host_hardware_bridge;
mod host_wifi_bridge;
mod inspector;
mod models;
mod monitor;
mod vm_driver;

use commands::SandboxState;
use tauri::Manager;

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(SandboxState::default())
        .invoke_handler(tauri::generate_handler![
            commands::get_system_capabilities,
            commands::inspect_host_paths,
            commands::inspect_uploaded_files,
            commands::check_vm_readiness,
            commands::bootstrap_vm_image,
            commands::start_sandbox,
            commands::rerun_sandbox,
            commands::pause_sandbox,
            commands::resume_sandbox,
            commands::send_sandbox_stdin,
            commands::run_sandbox_shell,
            commands::open_sandbox_terminal,
            commands::send_sandbox_terminal_input,
            commands::resize_sandbox_terminal,
            commands::close_sandbox_terminal,
            commands::capture_gui_window,
            commands::focus_gui_window,
            commands::create_sandbox_folder,
            commands::set_live_network_policy,
            commands::push_files_to_sandbox,
            commands::write_sandbox_file,
            commands::write_sandbox_file_b64,
            commands::list_sandbox_files,
            commands::preview_sandbox_file,
            commands::preview_staged_file,
            commands::pull_sandbox_file,
            commands::export_created_zip,
            commands::save_base64_file,
            commands::save_text_file,
            commands::get_memory_snapshot,
            commands::get_compute_metrics,
            commands::inspect_process_memory,
            commands::scan_process_memory,
            commands::export_pcap,
            commands::get_host_wifi_bridge_status,
            commands::set_host_wifi_bridge,
            commands::get_host_hardware_bridge_status,
            commands::set_host_hardware_bridge,
            commands::list_sandbox_snapshots,
            commands::create_sandbox_snapshot,
            commands::restore_sandbox_snapshot,
            commands::list_sandbox_pip_packages,
            commands::install_sandbox_pip_packages,
            commands::inspect_sqlite_file,
            commands::inspect_archive_file,
            commands::search_sandbox_project,
            commands::stop_and_wipe_sandbox,
        ])
        .build(tauri::generate_context!())
        .expect("error while building PySand")
        .run(|app_handle, event| {
            if let tauri::RunEvent::Exit = event {
                let state = app_handle.state::<SandboxState>();
                state.wipe_notify.notify_waiters();
                tauri::async_runtime::block_on(async {
                    state.wifi_bridge.lock().await.stop();
                    state.hw_bridge.lock().await.stop();
                });
                if let Ok(mut guard) = tauri::async_runtime::block_on(async {
                    tokio::time::timeout(
                        std::time::Duration::from_secs(3),
                        state.session.write(),
                    )
                    .await
                }) {
                    if let Some(mut session) = guard.take() {
                        let _ = tauri::async_runtime::block_on(session.wipe_and_stop());
                    }
                }
            }
        });
}
