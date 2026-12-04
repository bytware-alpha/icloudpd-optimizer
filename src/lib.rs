pub mod adjusted_source;
pub mod authorization_policy;
pub mod cli;
pub mod conflict_backoff;
pub mod conversion;
pub mod conversion_backend;
pub mod conversion_execution;
pub mod delete_authority;
#[cfg(target_os = "macos")]
pub mod keychain_authorization;
pub mod lane_budget;
pub mod legacy_upload_migration;
pub mod local_mirror;
pub mod manifest;
pub mod manifest_lock;
pub mod metrics;
pub mod monitor;
pub mod nas_index;
pub mod operation_hold;
pub mod prior_heic;
pub mod proof;
pub mod reconciliation;
pub mod reresolve;
pub mod service;
pub mod shared_placement;
#[cfg(target_os = "macos")]
pub mod smb_noreplace;
pub mod state_store;
pub mod stats;
mod strict_json;
pub mod stuck_sweeper;
pub mod upload;
pub mod workflow;

#[cfg(test)]
pub(crate) static PROCESS_PATH_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
