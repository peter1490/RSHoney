//! The one integration-test binary of `rsh-farm`.
//!
//! Every file of `tests/it/` is a module of this binary: a separate `tests/*.rs` file would be
//! one more executable of about 100 MB, and the build directory is the tightest resource of
//! this project. Add a test file as a module here; never add a file directly under `tests/`.
//!
//! Run one module with `cargo test --test it <module>::`, a service group with
//! `cargo test --features svc-mail --test it svc_mail::`.

mod common;

mod bus;
mod core_bus_contract;
mod core_check;
mod core_data_listener;
mod core_datagram;
mod core_delivery;
mod core_handover;
mod core_node_token;
mod core_objects;
mod core_pull;
mod core_reload;
mod core_tunnel;
mod core_visibility;
mod e2e_http;
mod ends_table;
mod kill_switches;
mod mysql_marks;
mod outbound;
mod proptests;
mod raw_requests;
mod reconcile;
mod s3_real;
mod safety;
mod secrets_table;
mod state_store;
mod twin;
#[cfg(unix)]
mod twin_agent;

// Service groups: each module starts with `#![cfg(feature = "svc-<group>")]`; its helpers are
// declared here behind the same feature so the module can `use crate::svc_<group>_support;`.
mod svc_datagram;
#[cfg(feature = "svc-datagram")]
mod svc_datagram_support;
mod svc_directory;
#[cfg(feature = "svc-directory")]
mod svc_directory_support;
mod svc_ftp;
mod svc_ftp_captured;
#[cfg(feature = "svc-ftp")]
mod svc_ftp_support;
mod svc_http;
mod svc_ldap_captured;
mod svc_mail;
#[cfg(feature = "svc-mail")]
mod svc_mail_support;
mod svc_mysql;
mod svc_mysql_captured;
#[cfg(feature = "svc-mysql")]
mod svc_mysql_support;
mod svc_postgres;
mod svc_postgres_captured;
#[cfg(feature = "svc-postgres")]
mod svc_postgres_support;
mod svc_redis;
mod svc_redis_captured;
#[cfg(feature = "svc-redis")]
mod svc_redis_support;
mod svc_shell;
#[cfg(feature = "svc-shell")]
mod svc_shell_support;
mod svc_smb_captured;
mod svc_smtp_captured;
mod svc_ssh_captured;
#[cfg(feature = "svc-shell")]
mod svc_ssh_twin;
mod svc_tds;
#[cfg(feature = "svc-tds")]
mod svc_tds_support;
mod svc_windows;
#[cfg(feature = "svc-windows")]
mod svc_windows_support;
mod svc_world;
