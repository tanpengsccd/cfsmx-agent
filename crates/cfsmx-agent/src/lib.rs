//! `cfsmx-agent` core library exposing daemon, transport, migration, updater, doctor, and service modules.

pub mod backfill;
pub mod cli;
pub mod config_store;
pub mod daemon;
pub mod destination;
pub mod doctor;
pub mod migrate;
pub mod paths;
pub mod service;
pub mod transport;
pub mod updater;

/// Semantic version of this agent binary.
pub const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Short Git commit SHA captured at build time.
pub const AGENT_GIT_SHA: &str = env!("CFSMX_GIT_SHA");
/// Rust target triple captured at build time.
pub const AGENT_BUILD_TARGET: &str = env!("CFSMX_BUILD_TARGET");

/// Initializes the process-wide `rustls` ring crypto provider once (idempotent).
#[expect(
    deprecated,
    reason = "ring backend avoids C/cmake/nasm cross-compilation dependencies on musl/armv7/windows-arm64"
)]
pub fn init_tls_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
