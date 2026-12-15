use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::SqlitePool;

pub async fn init_pool(database_url: &str) -> Result<SqlitePool, sqlx::Error> {
    let is_memory = is_in_memory_url(database_url);

    if !is_memory {
        if let Some(file_path) = extract_sqlite_file_path(database_url) {
            let path = Path::new(&file_path);
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    if let Err(err) = std::fs::create_dir_all(parent) {
                        tracing::error!(
                            "Failed to create SQLite parent directory {}: {}",
                            parent.display(),
                            err
                        );
                        return Err(sqlx::Error::Io(err));
                    }
                }
            }
        }
    }

    let mut options = SqliteConnectOptions::from_str(database_url)?
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .busy_timeout(Duration::from_millis(5000))
        .foreign_keys(true)
        .pragma("cache_size", "-16000");

    if !is_memory {
        options = options.create_if_missing(true);
    }

    let max_conns = if is_memory { 1 } else { 16 };
    let pool = SqlitePoolOptions::new()
        .max_connections(max_conns)
        .connect_with(options)
        .await?;

    sqlx::migrate!("./migrations").run(&pool).await?;

    Ok(pool)
}

fn is_in_memory_url(url: &str) -> bool {
    let trimmed = url.trim();
    let without_scheme = trimmed
        .strip_prefix("sqlite://")
        .or_else(|| trimmed.strip_prefix("sqlite:"))
        .unwrap_or(trimmed);
    let path_part = without_scheme.split('?').next().unwrap_or("");
    path_part == ":memory:"
}

fn extract_sqlite_file_path(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let without_scheme = trimmed
        .strip_prefix("sqlite://")
        .or_else(|| trimmed.strip_prefix("sqlite:"))
        .unwrap_or(trimmed);
    let path_part = without_scheme.split('?').next().unwrap_or("").trim();
    if path_part.is_empty() || path_part == ":memory:" {
        None
    } else {
        Some(path_part.to_string())
    }
}
