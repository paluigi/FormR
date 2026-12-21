//! SQLite connection setup and schema migrations.

use std::{str::FromStr, time::Duration};

use anyhow::Context;
use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};

/// Seconds a writer waits for a competing lock before giving up.
const BUSY_TIMEOUT: Duration = Duration::from_secs(10);

/// Opens the SQLite database, enables WAL mode and applies pending migrations.
///
/// The database file is created on demand unless the URL pins a `mode=ro` or
/// `mode=rw`, in which case the caller's choice is respected.
pub async fn connect(database_url: &str) -> anyhow::Result<SqlitePool> {
    let mut options = SqliteConnectOptions::from_str(database_url)
        .with_context(|| format!("invalid DATABASE_URL {database_url:?}"))?;
    if !database_url.contains("mode=") {
        options = options.create_if_missing(true);
    }
    options = options
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(true)
        .busy_timeout(BUSY_TIMEOUT);

    if let Some(parent) = options.get_filename().parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("cannot create data directory {}", parent.display()))?;
    }

    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect_with(options)
        .await
        .context("cannot open the SQLite database")?;
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .context("cannot apply database migrations")?;
    Ok(pool)
}
