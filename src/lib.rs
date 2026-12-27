//! FormR: a single-user, self-hosted form backend and builder.
//!
//! The crate is split in two layers. Everything outside [`web`] is plain
//! application logic (configuration, persistence, storage, notifications) and
//! can be exercised without HTTP. [`web`] wires that logic into an Axum router;
//! the binary is only responsible for process bootstrap.

pub mod api;
pub mod auth;
pub mod client_ip;
pub mod config;
pub mod db;
pub mod embed;
pub mod error;
pub mod models;
pub mod notify;
pub mod pattern;
pub mod rate_limit;
pub mod repository;
pub mod state;
pub mod storage;
pub mod totp;
pub mod util;
pub mod web;
pub mod xlsx;

pub use state::AppState;
pub use web::router;
