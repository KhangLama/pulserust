use std::collections::{HashMap, HashSet};

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use uuid::Uuid;

use crate::checker::validate_css_selector;
use crate::models::{
    format_utc_rfc3339, now_utc_rfc3339, CheckResultDto, CheckResultRow, DailyBarDto,
    HourlyRollupDto, HourlyRollupRow, IncidentDto, IncidentRow, LatencyStatsDto, MonitorDto,
    MonitorRow, MonitorSummaryDto, RecentCheckDto, MAX_INTERVAL_SECS,
};
use crate::routes::{api_err, compute_daily_bars_and_uptime, require_verified_email, ApiResult};
use crate::scheduler::execute_and_persist_check;
use crate::security::{generate_random_hex, quotas_for_plan, validate_target_url, AuthUser};
use crate::AppState;

#[derive(Deserialize)]
pub struct CreateMonitorPayload {
    pub name: String,
    pub monitor_type: String,
    pub url: Option<String>,
    pub method: Option<String>,
    pub headers: Option<HashMap<String, String>>,
    pub expected_status: Option<i64>,
    pub keyword: Option<String>,
    pub keyword_invert: Option<bool>,
    pub css_selector: Option<String>,
    pub interval_secs: Option<i64>,
    pub timeout_ms: Option<i64>,
    pub confirm_retries: Option<i64>,
    pub check_ssl: Option<bool>,
    pub ssl_warn_days: Option<i64>,
    pub channel_ids: Option<Vec<String>>,
}

fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Deserialize::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
pub struct UpdateMonitorPayload {
    pub name: Option<String>,
    pub url: Option<String>,
    pub method: Option<String>,
    pub headers: Option<HashMap<String, String>>,
    pub expected_status: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub keyword: Option<Option<String>>,
    pub keyword_invert: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub css_selector: Option<Option<String>>,
    pub interval_secs: Option<i64>,
    pub timeout_ms: Option<i64>,
    pub confirm_retries: Option<i64>,
    pub check_ssl: Option<bool>,
    pub ssl_warn_days: Option<i64>,
    pub channel_ids: Option<Vec<String>>,
}

#[derive(Serialize)]
pub struct ListMonitorsResponse {
    pub monitors: Vec<MonitorDto>,
    pub summary: MonitorSummaryDto,
}

#[derive(Serialize)]
pub struct MonitorSingleResponse {
    pub monitor: MonitorDto,
}

#[derive(Serialize)]
pub struct MonitorDetailResponse {
    pub monitor: MonitorDto,
    pub checks: Vec<CheckResultDto>,
    pub latency_stats: LatencyStatsDto,
    pub hourly_rollups: Vec<HourlyRollupDto>,
    pub daily_uptime: Vec<DailyBarDto>,
    pub incidents: Vec<IncidentDto>,
}

#[derive(Serialize)]
pub struct CheckNowResponse {
    pub monitor: MonitorDto,
    pub check: CheckResultDto,
}

async fn load_monitor_channel_ids(
    pool: &SqlitePool,
    monitor_id: &str,
) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT channel_id FROM monitor_channels WHERE monitor_id = ?")
        .bind(monitor_id)
        .fetch_all(pool)
        .await
}

#[derive(sqlx::FromRow)]
struct RecentCheckQueryRow {
    is_up: i64,
    latency_ms: i64,
    checked_at: String,
}

async fn load_recent_checks(
    pool: &SqlitePool,
    monitor_id: &str,
) -> Result<(Vec<i64>, Vec<RecentCheckDto>), sqlx::Error> {
    let mut rows: Vec<RecentCheckQueryRow> = sqlx::query_as(
        "SELECT is_up, latency_ms, checked_at FROM check_results WHERE monitor_id = ? ORDER BY checked_at DESC, id DESC LIMIT 20",
    )
    .bind(monitor_id)
    .fetch_all(pool)
    .await?;
    rows.reverse();
    let mut recent_latencies = Vec::with_capacity(rows.len());
    let mut recent_checks = Vec::with_capacity(rows.len());
    for r in rows {
        recent_latencies.push(r.latency_ms);
        recent_checks.push(RecentCheckDto {
            is_up: r.is_up != 0,
            latency_ms: r.latency_ms,
            checked_at: r.checked_at,
        });
    }
    Ok((recent_latencies, recent_checks))
}

fn compute_latency_stats(checks: &[CheckResultDto]) -> LatencyStatsDto {
    if checks.is_empty() {
        return LatencyStatsDto {
            p50_ms: None,
            p95_ms: None,
            max_ms: None,
            min_ms: None,
            sample_count: 0,
        };
    }

    let mut latencies: Vec<i64> = checks.iter().map(|c| c.latency_ms).collect();
    latencies.sort_unstable();
    let n = latencies.len();
    let idx = |p: f64| -> usize {
        (((n as f64) * p).ceil() as usize)
            .saturating_sub(1)
            .min(n - 1)
    };

    LatencyStatsDto {
        p50_ms: Some(latencies[idx(0.50)]),
        p95_ms: Some(latencies[idx(0.95)]),
        max_ms: Some(latencies[n - 1]),
        min_ms: Some(latencies[0]),
        sample_count: n,
    }
}

async fn build_monitor_dto(pool: &SqlitePool, row: &MonitorRow) -> Result<MonitorDto, sqlx::Error> {
    let channel_ids = load_monitor_channel_ids(pool, &row.id).await?;
    let (recent_latencies, recent_checks) = load_recent_checks(pool, &row.id).await?;
    Ok(MonitorDto::from_row(
        row,
        channel_ids,
        recent_latencies,
        recent_checks,
    ))
}

fn validate_headers_no_host(
    headers: &HashMap<String, String>,
) -> Result<(), (StatusCode, Json<crate::models::ApiError>)> {
    for key in headers.keys() {
        if key.trim().eq_ignore_ascii_case("host") {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                "Overriding the Host header is not allowed",
            ));
        }
    }
    Ok(())
}

async fn verify_channel_ownership(
    pool: &SqlitePool,
    user_id: &str,
    channel_ids: &[String],
) -> Result<Vec<String>, (StatusCode, Json<crate::models::ApiError>)> {
    let mut seen = HashSet::new();
    let mut unique = Vec::new();
    for id in channel_ids {
        let trimmed = id.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
            unique.push(trimmed.to_string());
        }
    }

    for ch_id in &unique {
        let owned: Option<String> = sqlx::query_scalar(
            "SELECT id FROM notification_channels WHERE id = ? AND user_id = ?",
        )
        .bind(ch_id)
        .bind(user_id)
        .fetch_optional(pool)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

        if owned.is_none() {
            return Err(api_err(
                StatusCode::NOT_FOUND,
                format!("Notification channel '{ch_id}' not found"),
            ));
        }
    }

    Ok(unique)
}

pub async fn list_monitors(
    State(state): State<AppState>,
    auth_user: AuthUser,
) -> ApiResult<Json<ListMonitorsResponse>> {
    let rows: Vec<MonitorRow> = sqlx::query_as(
        "SELECT * FROM monitors WHERE user_id = ? ORDER BY created_at DESC",
    )
    .bind(&auth_user.id)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let mut monitors = Vec::with_capacity(rows.len());
    let mut up = 0;
    let mut down = 0;
    let mut paused = 0;
    let mut pending = 0;
    let mut lat_sum: i64 = 0;
    let mut lat_count: i64 = 0;

    for row in &rows {
        match row.status.as_str() {
            "up" => up += 1,
            "down" => down += 1,
            "paused" => paused += 1,
            _ => pending += 1,
        }
        if let Some(lat) = row.last_latency_ms {
            lat_sum += lat;
            lat_count += 1;
        }
        let dto = build_monitor_dto(&state.pool, row)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        monitors.push(dto);
    }

    let active_incidents: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM incidents i \
         INNER JOIN monitors m ON m.id = i.monitor_id \
         WHERE m.user_id = ? AND i.resolved_at IS NULL",
    )
    .bind(&auth_user.id)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let avg_latency_ms = if lat_count > 0 {
        Some(lat_sum / lat_count)
    } else {
        None
    };

    Ok(Json(ListMonitorsResponse {
        summary: MonitorSummaryDto {
            total: rows.len() as i64,
            up,
            down,
            paused,
            pending,
            avg_latency_ms,
            active_incidents,
        },
        monitors,
    }))
}

pub async fn create_monitor(
    State(state): State<AppState>,
    auth_user: AuthUser,
    Json(payload): Json<CreateMonitorPayload>,
) -> ApiResult<(StatusCode, Json<MonitorSingleResponse>)> {
    require_verified_email(&state, &auth_user)?;

    let name = payload.name.trim().to_string();
    if name.is_empty() {
        return Err(api_err(StatusCode::BAD_REQUEST, "Monitor name is required"));
    }

    let monitor_type = payload.monitor_type.trim().to_string();
    if !matches!(monitor_type.as_str(), "http" | "web_change" | "heartbeat") {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "monitor_type must be 'http', 'web_change', or 'heartbeat'",
        ));
    }

    let quotas = quotas_for_plan(&auth_user.plan, &state.config);
    let current_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM monitors WHERE user_id = ?")
            .bind(&auth_user.id)
            .fetch_one(&state.pool)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    if current_count >= quotas.max_monitors {
        return Err(api_err(
            StatusCode::FORBIDDEN,
            format!(
                "Monitor quota reached ({} monitors max on {} plan)",
                quotas.max_monitors, auth_user.plan
            ),
        ));
    }

    let interval_secs = payload.interval_secs.unwrap_or(60);
    if interval_secs < quotas.min_interval_secs || interval_secs > MAX_INTERVAL_SECS {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            format!(
                "interval_secs must be between {} and {} seconds on {} plan",
                quotas.min_interval_secs, MAX_INTERVAL_SECS, auth_user.plan
            ),
        ));
    }

    let timeout_ms = payload.timeout_ms.unwrap_or(10_000);
    if !(100..=120_000).contains(&timeout_ms) {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "timeout_ms must be between 100 and 120000",
        ));
    }
    let confirm_retries = payload.confirm_retries.unwrap_or(2);
    if !(0..=20).contains(&confirm_retries) {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "confirm_retries must be between 0 and 20",
        ));
    }
    let expected_status = payload.expected_status.unwrap_or(200);
    let check_ssl = if payload.check_ssl.unwrap_or(true) {
        1i64
    } else {
        0i64
    };
    let ssl_warn_days = payload.ssl_warn_days.unwrap_or(14);
    if !(0..=3650).contains(&ssl_warn_days) {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "ssl_warn_days must be between 0 and 3650",
        ));
    }
    let keyword_invert = if payload.keyword_invert.unwrap_or(false) {
        1i64
    } else {
        0i64
    };

    let headers_map = payload.headers.unwrap_or_default();
    validate_headers_no_host(&headers_map)?;
    let headers_json = serde_json::to_string(&headers_map)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, format!("Invalid headers: {e}")))?;

    let method = payload
        .method
        .unwrap_or_else(|| "GET".to_string())
        .trim()
        .to_ascii_uppercase();
    if !matches!(
        method.as_str(),
        "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "PATCH" | "OPTIONS"
    ) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Unsupported HTTP method"));
    }

    let (url, heartbeat_token, css_selector) = if monitor_type == "heartbeat" {
        (None, Some(generate_random_hex(16)), None)
    } else {
        let raw_url = payload
            .url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| api_err(StatusCode::BAD_REQUEST, "url is required for HTTP/Web-Change monitors"))?;

        validate_target_url(raw_url, state.config.allow_private_targets)
            .await
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;

        let css = if monitor_type == "web_change" {
            if let Some(ref sel) = payload.css_selector {
                validate_css_selector(sel)
                    .map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;
            }
            payload
                .css_selector
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        } else {
            None
        };

        (Some(raw_url.to_string()), None, css)
    };

    let channel_ids = match payload.channel_ids {
        Some(ref ids) => verify_channel_ownership(&state.pool, &auth_user.id, ids).await?,
        None => Vec::new(),
    };

    let monitor_id = Uuid::new_v4().to_string();
    let now_dt = Utc::now();
    let now_str = format_utc_rfc3339(now_dt);
    let next_check_at = if monitor_type == "heartbeat" {
        format_utc_rfc3339(
            now_dt + ChronoDuration::seconds(interval_secs.clamp(1, MAX_INTERVAL_SECS)),
        )
    } else {
        now_str.clone()
    };

    let keyword = payload.keyword.filter(|k| !k.trim().is_empty());

    sqlx::query(
        "INSERT INTO monitors ( \
            id, user_id, name, monitor_type, url, method, headers_json, expected_status, \
            keyword, keyword_invert, css_selector, heartbeat_token, interval_secs, timeout_ms, \
            confirm_retries, check_ssl, ssl_warn_days, status, consecutive_failures, \
            next_check_at, created_at, updated_at \
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', 0, ?, ?, ?)",
    )
    .bind(&monitor_id)
    .bind(&auth_user.id)
    .bind(&name)
    .bind(&monitor_type)
    .bind(&url)
    .bind(&method)
    .bind(&headers_json)
    .bind(expected_status)
    .bind(&keyword)
    .bind(keyword_invert)
    .bind(&css_selector)
    .bind(&heartbeat_token)
    .bind(interval_secs)
    .bind(timeout_ms)
    .bind(confirm_retries)
    .bind(check_ssl)
    .bind(ssl_warn_days)
    .bind(&next_check_at)
    .bind(&now_str)
    .bind(&now_str)
    .execute(&state.pool)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    for ch_id in &channel_ids {
        sqlx::query("INSERT INTO monitor_channels (monitor_id, channel_id) VALUES (?, ?)")
            .bind(&monitor_id)
            .bind(ch_id)
            .execute(&state.pool)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }

    let row: MonitorRow = sqlx::query_as("SELECT * FROM monitors WHERE id = ?")
        .bind(&monitor_id)
        .fetch_one(&state.pool)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let dto = build_monitor_dto(&state.pool, &row)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok((StatusCode::CREATED, Json(MonitorSingleResponse { monitor: dto })))
}

pub async fn get_monitor(
    State(state): State<AppState>,
    auth_user: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Json<MonitorDetailResponse>> {
    let row: MonitorRow =
        sqlx::query_as("SELECT * FROM monitors WHERE id = ? AND user_id = ?")
            .bind(&id)
            .bind(&auth_user.id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
            .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "Monitor not found"))?;

    let monitor = build_monitor_dto(&state.pool, &row)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let check_rows: Vec<CheckResultRow> = sqlx::query_as(
        "SELECT * FROM check_results WHERE monitor_id = ? ORDER BY checked_at DESC, id DESC LIMIT 50",
    )
    .bind(&id)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    let checks: Vec<CheckResultDto> = check_rows.iter().map(CheckResultDto::from).collect();
    let latency_stats = compute_latency_stats(&checks);

    let start_90d = format!(
        "{}T00:00:00Z",
        (Utc::now().date_naive() - ChronoDuration::days(89)).format("%Y-%m-%d")
    );
    let rollup_rows: Vec<HourlyRollupRow> = sqlx::query_as(
        "SELECT * FROM hourly_rollups WHERE monitor_id = ? AND hour_bucket >= ? ORDER BY hour_bucket ASC",
    )
    .bind(&id)
    .bind(&start_90d)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    let hourly_rollups: Vec<HourlyRollupDto> =
        rollup_rows.iter().map(HourlyRollupDto::from).collect();

    let (daily_uptime, _) = compute_daily_bars_and_uptime(&state.pool, &id)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let incident_rows: Vec<IncidentRow> = sqlx::query_as(
        "SELECT * FROM incidents WHERE monitor_id = ? ORDER BY started_at DESC, rowid DESC LIMIT 30",
    )
    .bind(&id)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    let incidents: Vec<IncidentDto> = incident_rows.iter().map(IncidentDto::from).collect();

    Ok(Json(MonitorDetailResponse {
        monitor,
        checks,
        latency_stats,
        hourly_rollups,
        daily_uptime,
        incidents,
    }))
}

pub async fn update_monitor(
    State(state): State<AppState>,
    auth_user: AuthUser,
    Path(id): Path<String>,
    Json(payload): Json<UpdateMonitorPayload>,
) -> ApiResult<Json<MonitorSingleResponse>> {
    let existing: MonitorRow =
        sqlx::query_as("SELECT * FROM monitors WHERE id = ? AND user_id = ?")
            .bind(&id)
            .bind(&auth_user.id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
            .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "Monitor not found"))?;

    let quotas = quotas_for_plan(&auth_user.plan, &state.config);

    let name = match payload.name {
        Some(n) => {
            let t = n.trim().to_string();
            if t.is_empty() {
                return Err(api_err(StatusCode::BAD_REQUEST, "Monitor name cannot be empty"));
            }
            t
        }
        None => existing.name.clone(),
    };

    let interval_secs = payload.interval_secs.unwrap_or(existing.interval_secs);
    if interval_secs < quotas.min_interval_secs || interval_secs > MAX_INTERVAL_SECS {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            format!(
                "interval_secs must be between {} and {} seconds on {} plan",
                quotas.min_interval_secs, MAX_INTERVAL_SECS, auth_user.plan
            ),
        ));
    }

    let timeout_ms = payload.timeout_ms.unwrap_or(existing.timeout_ms);
    if !(100..=120_000).contains(&timeout_ms) {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "timeout_ms must be between 100 and 120000",
        ));
    }
    let confirm_retries = payload.confirm_retries.unwrap_or(existing.confirm_retries);
    if !(0..=20).contains(&confirm_retries) {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "confirm_retries must be between 0 and 20",
        ));
    }
    let expected_status = payload.expected_status.unwrap_or(existing.expected_status);
    let check_ssl = payload
        .check_ssl
        .map(|b| if b { 1i64 } else { 0i64 })
        .unwrap_or(existing.check_ssl);
    let ssl_warn_days = payload.ssl_warn_days.unwrap_or(existing.ssl_warn_days);
    if !(0..=3650).contains(&ssl_warn_days) {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "ssl_warn_days must be between 0 and 3650",
        ));
    }
    let keyword_invert = payload
        .keyword_invert
        .map(|b| if b { 1i64 } else { 0i64 })
        .unwrap_or(existing.keyword_invert);

    let keyword = match payload.keyword {
        Some(Some(k)) => {
            if k.trim().is_empty() {
                None
            } else {
                Some(k)
            }
        }
        Some(None) => None,
        None => existing.keyword.clone(),
    };

    let headers_json = match payload.headers {
        Some(h) => {
            validate_headers_no_host(&h)?;
            serde_json::to_string(&h)
                .map_err(|e| api_err(StatusCode::BAD_REQUEST, format!("Invalid headers: {e}")))?
        }
        None => existing.headers_json.clone(),
    };

    let method = match payload.method {
        Some(m) => {
            let up = m.trim().to_ascii_uppercase();
            if !matches!(
                up.as_str(),
                "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "PATCH" | "OPTIONS"
            ) {
                return Err(api_err(StatusCode::BAD_REQUEST, "Unsupported HTTP method"));
            }
            up
        }
        None => existing.method.clone(),
    };

    let url = if existing.monitor_type == "heartbeat" {
        None
    } else {
        match payload.url {
            Some(u) => {
                let trimmed = u.trim().to_string();
                validate_target_url(&trimmed, state.config.allow_private_targets)
                    .await
                    .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
                Some(trimmed)
            }
            None => existing.url.clone(),
        }
    };

    let css_selector = if existing.monitor_type == "web_change" {
        match payload.css_selector {
            Some(Some(sel)) => {
                let trimmed = sel.trim().to_string();
                if trimmed.is_empty() {
                    None
                } else {
                    validate_css_selector(&trimmed)
                        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;
                    Some(trimmed)
                }
            }
            Some(None) => None,
            None => existing.css_selector.clone(),
        }
    } else {
        None
    };

    let new_channel_ids = match payload.channel_ids {
        Some(ref ids) => Some(verify_channel_ownership(&state.pool, &auth_user.id, ids).await?),
        None => None,
    };

    let updated_at = now_utc_rfc3339();
    sqlx::query(
        "UPDATE monitors SET \
            name = ?, url = ?, method = ?, headers_json = ?, expected_status = ?, \
            keyword = ?, keyword_invert = ?, css_selector = ?, interval_secs = ?, \
            timeout_ms = ?, confirm_retries = ?, check_ssl = ?, ssl_warn_days = ?, updated_at = ? \
         WHERE id = ? AND user_id = ?",
    )
    .bind(&name)
    .bind(&url)
    .bind(&method)
    .bind(&headers_json)
    .bind(expected_status)
    .bind(&keyword)
    .bind(keyword_invert)
    .bind(&css_selector)
    .bind(interval_secs)
    .bind(timeout_ms)
    .bind(confirm_retries)
    .bind(check_ssl)
    .bind(ssl_warn_days)
    .bind(&updated_at)
    .bind(&id)
    .bind(&auth_user.id)
    .execute(&state.pool)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    if let Some(ch_ids) = new_channel_ids {
        sqlx::query("DELETE FROM monitor_channels WHERE monitor_id = ?")
            .bind(&id)
            .execute(&state.pool)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        for ch_id in &ch_ids {
            sqlx::query("INSERT INTO monitor_channels (monitor_id, channel_id) VALUES (?, ?)")
                .bind(&id)
                .bind(ch_id)
                .execute(&state.pool)
                .await
                .map_err(|e| {
                    api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"))
                })?;
        }
    }

    let row: MonitorRow = sqlx::query_as("SELECT * FROM monitors WHERE id = ?")
        .bind(&id)
        .fetch_one(&state.pool)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let dto = build_monitor_dto(&state.pool, &row)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Json(MonitorSingleResponse { monitor: dto }))
}

pub async fn delete_monitor(
    State(state): State<AppState>,
    auth_user: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let res = sqlx::query("DELETE FROM monitors WHERE id = ? AND user_id = ?")
        .bind(&id)
        .bind(&auth_user.id)
        .execute(&state.pool)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    if res.rows_affected() == 0 {
        return Err(api_err(StatusCode::NOT_FOUND, "Monitor not found"));
    }

    state.monitor_locks.lock().await.remove(&id);

    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn check_now(
    State(state): State<AppState>,
    auth_user: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Json<CheckNowResponse>> {
    if !state.check_now_limiter.check(&auth_user.id).await {
        return Err(api_err(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many manual checks; please slow down",
        ));
    }

    let row: MonitorRow =
        sqlx::query_as("SELECT * FROM monitors WHERE id = ? AND user_id = ?")
            .bind(&id)
            .bind(&auth_user.id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
            .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "Monitor not found"))?;

    if row.monitor_type == "heartbeat" {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "Heartbeat monitors cannot be actively checked; send a ping to /api/heartbeat/:token",
        ));
    }

    let (updated_row, check_row) = execute_and_persist_check(&state, &row)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let monitor_dto = build_monitor_dto(&state.pool, &updated_row)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Json(CheckNowResponse {
        monitor: monitor_dto,
        check: CheckResultDto::from(&check_row),
    }))
}

pub async fn toggle_monitor(
    State(state): State<AppState>,
    auth_user: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Json<MonitorSingleResponse>> {
    let existing: MonitorRow =
        sqlx::query_as("SELECT * FROM monitors WHERE id = ? AND user_id = ?")
            .bind(&id)
            .bind(&auth_user.id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
            .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "Monitor not found"))?;

    let now_dt = Utc::now();
    let now_str = format_utc_rfc3339(now_dt);

    if existing.status == "paused" {
        let next_check_at = if existing.monitor_type == "heartbeat" {
            format_utc_rfc3339(
                now_dt + ChronoDuration::seconds(existing.interval_secs.clamp(1, MAX_INTERVAL_SECS)),
            )
        } else {
            now_str.clone()
        };
        sqlx::query(
            "UPDATE monitors SET status = 'pending', consecutive_failures = 0, next_check_at = ?, updated_at = ? WHERE id = ?",
        )
        .bind(&next_check_at)
        .bind(&now_str)
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    } else {
        sqlx::query("UPDATE monitors SET status = 'paused', updated_at = ? WHERE id = ?")
            .bind(&now_str)
            .bind(&id)
            .execute(&state.pool)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }

    let row: MonitorRow = sqlx::query_as("SELECT * FROM monitors WHERE id = ?")
        .bind(&id)
        .fetch_one(&state.pool)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let dto = build_monitor_dto(&state.pool, &row)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Json(MonitorSingleResponse { monitor: dto }))
}
