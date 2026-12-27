//! Admin area: sign-in, forms, submissions and settings.
//!
//! Every route under `/admin` sits behind [`respond::require_admin`], which is
//! applied once in [`crate::web::router`] rather than per handler.

pub mod forms;
pub mod keys;
pub mod login;
pub mod password;
pub mod settings;
pub mod submissions;
pub mod twofactor;
