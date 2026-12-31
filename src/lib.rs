//! Resolve `kred://` URIs to credentials in Keeper and other vaults.
//!
//! `kred` is a command line and a daemon. The daemon holds the grants and
//! talks to a Python worker, which wraps Keeper Commander. See
//! `spec/mvp-spec.md`.

mod audit;
mod backend;
pub mod cli;
pub mod config;
mod daemon;
pub mod error;
pub mod keeper;
pub mod manifest;
mod prompt;
mod protocol;
pub mod record;
pub mod uri;
mod worker;

pub use error::{Code, Error, Result};
pub use uri::Uri;

/// Package version, from the git tag (see build.rs).
pub const PKG_VERSION: &str = env!("KRED_VERSION");
