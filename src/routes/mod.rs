pub mod admin;
pub mod auth;
pub mod channels;
pub mod incidents;
pub mod monitors;
pub mod public;
pub mod status_pages;

use std::collections::HashMap;

use axum::http::StatusCode;
use axum::Json;
use chrono::{Duration as ChronoDuration, Utc};
use sqlx::{FromRow, SqlitePool};

use crate::models::{ApiError, DailyBarDto};
use crate::security::AuthUser;
use crate::AppState;

pub type ApiResult<T> = Result<T, (StatusCode, Json<ApiError>)>;

pub fn api_err(status: StatusCode, msg: impl Into<String>) -> (StatusCode, Json<ApiError>) {
    (status, Json(ApiError::new(msg)))
}

pub fn require_verified_email(state: &AppState, auth_user: &AuthUser) -> ApiResult<()> {
    if state.config.require_email_verification && !auth_user.is_admin && !auth_user.email_verified {
        return Err(api_err(
            StatusCode::FORBIDDEN,
            "Please verify your email address before creating resources.",
        ));
    }
    Ok(())
}

#[derive(FromRow)]
struct HourAggregateRow {
    hour_bucket: String,
    total_checks: i64,
    up_checks: i64,
}

/// Computes 90-day daily uptime bars, 90-day uptime percentage, and aggregated
/// `(overall_total, overall_up)` check counts by merging persisted `hourly_rollups`
/// with live `check_results` (where live raw buckets override/fill any matching hour bucket
/// so newly created monitors reflect uptime immediately).
pub async fn compute_daily_bars_and_uptime_with_counts(
    pool: &SqlitePool,
    monitor_id: &str,
) -> Result<(Vec<DailyBarDto>, f64, i64, i64), sqlx::Error> {
    let today = Utc::now().date_naive();
    let start_date = today - ChronoDuration::days(89);
    let start_boundary = format!("{}T00:00:00Z", start_date.format("%Y-%m-%d"));

    let rollup_rows: Vec<HourAggregateRow> = sqlx::query_as(
        "SELECT hour_bucket, total_checks, up_checks \
         FROM hourly_rollups \
         WHERE monitor_id = ? AND hour_bucket >= ?",
    )
    .bind(monitor_id)
    .bind(&start_boundary)
    .fetch_all(pool)
    .await?;

    let live_rows: Vec<HourAggregateRow> = sqlx::query_as(
        "SELECT substr(checked_at, 1, 13) || ':00:00Z' AS hour_bucket, \
                COUNT(*) AS total_checks, \
                COALESCE(SUM(is_up), 0) AS up_checks \
         FROM check_results \
         WHERE monitor_id = ? AND checked_at >= ? \
         GROUP BY hour_bucket",
    )
    .bind(monitor_id)
    .bind(&start_boundary)
    .fetch_all(pool)
    .await?;

    let mut hour_map: HashMap<String, (i64, i64)> = HashMap::new();
    for r in rollup_rows {
        hour_map.insert(r.hour_bucket, (r.total_checks, r.up_checks));
    }
    for r in live_rows {
        hour_map.insert(r.hour_bucket, (r.total_checks, r.up_checks));
    }

    let mut day_map: HashMap<String, (i64, i64)> = HashMap::new();
    for (hour_bucket, (total, up)) in hour_map {
        if let Some(date_key) = hour_bucket.get(..10) {
            let entry = day_map.entry(date_key.to_string()).or_insert((0, 0));
            entry.0 += total;
            entry.1 += up;
        }
    }

    let mut bars = Vec::with_capacity(90);
    let mut overall_total: i64 = 0;
    let mut overall_up: i64 = 0;

    for offset in 0..90 {
        let date_str = (start_date + ChronoDuration::days(offset))
            .format("%Y-%m-%d")
            .to_string();
        let (total_checks, up_checks) = day_map.get(&date_str).copied().unwrap_or((0, 0));
        overall_total += total_checks;
        overall_up += up_checks;

        if total_checks == 0 {
            bars.push(DailyBarDto {
                date: date_str,
                uptime_pct: None,
                total_checks: 0,
                status: "no_data".to_string(),
            });
        } else {
            let pct = ((up_checks as f64 / total_checks as f64) * 10000.0).round() / 100.0;
            let status = if pct >= 99.5 {
                "up"
            } else if pct > 0.0 {
                "degraded"
            } else {
                "down"
            };
            bars.push(DailyBarDto {
                date: date_str,
                uptime_pct: Some(pct),
                total_checks,
                status: status.to_string(),
            });
        }
    }

    let uptime_90d_pct = if overall_total == 0 {
        100.0
    } else {
        ((overall_up as f64 / overall_total as f64) * 10000.0).round() / 100.0
    };

    Ok((bars, uptime_90d_pct, overall_total, overall_up))
}

/// Computes 90-day daily uptime bars and 90-day uptime percentage by merging
/// persisted `hourly_rollups` with live `check_results` (where live raw buckets
/// override/fill any matching hour bucket so newly created monitors reflect uptime immediately).
pub async fn compute_daily_bars_and_uptime(
    pool: &SqlitePool,
    monitor_id: &str,
) -> Result<(Vec<DailyBarDto>, f64), sqlx::Error> {
    let (bars, uptime_90d_pct, _, _) =
        compute_daily_bars_and_uptime_with_counts(pool, monitor_id).await?;
    Ok((bars, uptime_90d_pct))
}
