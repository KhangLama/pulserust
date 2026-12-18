use axum::extract::{Path, State};
use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse};
use axum::Json;
use serde::Serialize;
use sqlx::FromRow;

use crate::models::{
    now_utc_rfc3339, MonitorRow, PublicStatusIncidentDto, PublicStatusMonitorDto,
    PublicStatusPageMetaDto, PublicStatusResponseDto, StatusPageRow,
};
use crate::routes::{api_err, compute_daily_bars_and_uptime_with_counts, ApiResult};
use crate::scheduler::record_heartbeat_ping;
use crate::AppState;

const LANDING_HTML: &str = include_str!("../../assets/landing.html");
const HERO_WEBP: &[u8] = include_bytes!("../../assets/hero.webp");
const INDEX_HTML: &str = include_str!("../../assets/index.html");
const STATUS_HTML: &str = include_str!("../../assets/status.html");

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

pub async fn serve_landing(State(state): State<AppState>) -> Html<String> {
    let rendered = LANDING_HTML
        .replace("{{APP_NAME}}", &html_escape(&state.config.app_name))
        .replace("{{REPO_URL}}", &html_escape(&state.config.repo_url))
        .replace("{{CONTACT_URL}}", &html_escape(&state.config.contact_url));
    Html(rendered)
}

pub async fn serve_hero_image() -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "image/webp"),
            (
                header::CACHE_CONTROL,
                "public, max-age=31536000, immutable",
            ),
        ],
        HERO_WEBP,
    )
}

pub async fn serve_dashboard(State(state): State<AppState>) -> Html<String> {
    let rendered = INDEX_HTML.replace("{{APP_NAME}}", &html_escape(&state.config.app_name));
    Html(rendered)
}

pub async fn serve_status_page(
    State(state): State<AppState>,
    Path(_slug): Path<String>,
) -> Html<String> {
    let rendered = STATUS_HTML.replace("{{APP_NAME}}", &html_escape(&state.config.app_name));
    Html(rendered)
}

#[derive(Serialize)]
pub struct HealthResponse {
    pub status: String,
    pub db: String,
    pub app_name: String,
    pub active_monitors: i64,
    pub memory_rss_bytes: u64,
}

fn read_process_rss_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
            if let Some(rss_pages_str) = statm.split_whitespace().nth(1) {
                if let Ok(pages) = rss_pages_str.parse::<u64>() {
                    return pages * 4096;
                }
            }
        }
        0
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

pub async fn health(
    State(state): State<AppState>,
) -> (StatusCode, Json<HealthResponse>) {
    let db_ok = sqlx::query_scalar::<_, i64>("SELECT 1")
        .fetch_one(&state.pool)
        .await
        .is_ok();

    if !db_ok {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(HealthResponse {
                status: "error".to_string(),
                db: "error".to_string(),
                app_name: state.config.app_name.clone(),
                active_monitors: 0,
                memory_rss_bytes: read_process_rss_bytes(),
            }),
        );
    }

    let active_monitors: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM monitors WHERE status != 'paused'")
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0);

    (
        StatusCode::OK,
        Json(HealthResponse {
            status: "ok".to_string(),
            db: "ok".to_string(),
            app_name: state.config.app_name.clone(),
            active_monitors,
            memory_rss_bytes: read_process_rss_bytes(),
        }),
    )
}

#[derive(Serialize)]
pub struct PublicConfigResponse {
    pub app_name: String,
    pub app_url: String,
    pub allow_registration: bool,
    pub self_hosted_unlimited: bool,
    pub email_verification_required: bool,
    pub google_oauth_enabled: bool,
    pub repo_url: String,
    pub contact_url: String,
}

pub async fn public_config(State(state): State<AppState>) -> Json<PublicConfigResponse> {
    Json(PublicConfigResponse {
        app_name: state.config.app_name.clone(),
        app_url: state.config.app_url.clone(),
        allow_registration: state.config.allow_registration,
        self_hosted_unlimited: state.config.self_hosted_unlimited,
        email_verification_required: state.config.require_email_verification,
        google_oauth_enabled: state.config.google_oauth_enabled(),
        repo_url: state.config.repo_url.clone(),
        contact_url: state.config.contact_url.clone(),
    })
}

#[derive(Serialize)]
pub struct HeartbeatResponse {
    pub ok: bool,
    pub monitor_id: String,
    pub status: String,
    pub received_at: String,
}

pub async fn heartbeat_ping(
    State(state): State<AppState>,
    Path(token): Path<String>,
) -> ApiResult<Json<HeartbeatResponse>> {
    let trimmed_token = token.trim();
    if !state.heartbeat_limiter.check(trimmed_token).await {
        return Err(api_err(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many heartbeat pings",
        ));
    }

    let monitor: MonitorRow =
        sqlx::query_as("SELECT * FROM monitors WHERE heartbeat_token = ?")
            .bind(trimmed_token)
            .fetch_optional(&state.pool)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
            .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "Unknown heartbeat token"))?;

    if monitor.status == "paused" {
        return Ok(Json(HeartbeatResponse {
            ok: true,
            monitor_id: monitor.id,
            status: "paused".to_string(),
            received_at: now_utc_rfc3339(),
        }));
    }

    let received_at = record_heartbeat_ping(&state, &monitor.id)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    Ok(Json(HeartbeatResponse {
        ok: true,
        monitor_id: monitor.id,
        status: "up".to_string(),
        received_at,
    }))
}

#[derive(FromRow)]
struct PublicIncidentJoinRow {
    id: String,
    monitor_id: String,
    monitor_name: String,
    kind: String,
    summary: String,
    started_at: String,
    resolved_at: Option<String>,
}

pub async fn public_status(
    State(state): State<AppState>,
    Path(slug): Path<String>,
) -> ApiResult<Json<PublicStatusResponseDto>> {
    let page: StatusPageRow = sqlx::query_as(
        "SELECT * FROM status_pages WHERE slug = ? AND is_public = 1",
    )
    .bind(slug.trim())
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
    .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "Status page not found"))?;

    let monitor_rows: Vec<MonitorRow> = sqlx::query_as(
        "SELECT m.* FROM monitors m \
         INNER JOIN status_page_monitors spm ON spm.monitor_id = m.id \
         WHERE spm.status_page_id = ? \
         ORDER BY spm.display_order ASC",
    )
    .bind(&page.id)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let mut monitors = Vec::with_capacity(monitor_rows.len());
    let mut sum_total: i64 = 0;
    let mut sum_up: i64 = 0;
    for m in &monitor_rows {
        let (daily_bars, uptime_90d_pct, mon_total, mon_up) =
            compute_daily_bars_and_uptime_with_counts(&state.pool, &m.id)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        sum_total += mon_total;
        sum_up += mon_up;

        monitors.push(PublicStatusMonitorDto {
            id: m.id.clone(),
            name: m.name.clone(),
            monitor_type: m.monitor_type.clone(),
            status: m.status.clone(),
            last_latency_ms: m.last_latency_ms,
            last_checked_at: m.last_checked_at.clone(),
            uptime_90d_pct,
            daily_bars,
        });
    }

    let overall_uptime_90d_pct = if sum_total == 0 {
        100.0
    } else {
        ((sum_up as f64 / sum_total as f64) * 10000.0).round() / 100.0
    };

    let incident_rows: Vec<PublicIncidentJoinRow> = sqlx::query_as(
        "SELECT i.id, i.monitor_id, m.name AS monitor_name, i.kind, i.summary, i.started_at, i.resolved_at \
         FROM incidents i \
         INNER JOIN monitors m ON m.id = i.monitor_id \
         INNER JOIN status_page_monitors spm ON spm.monitor_id = m.id \
         WHERE spm.status_page_id = ? \
         ORDER BY i.started_at DESC, i.rowid DESC \
         LIMIT 30",
    )
    .bind(&page.id)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let open_warning_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM incidents i \
         INNER JOIN status_page_monitors spm ON spm.monitor_id = i.monitor_id \
         WHERE spm.status_page_id = ? \
           AND i.resolved_at IS NULL \
           AND i.kind IN ('ssl_expiry', 'content_change')",
    )
    .bind(&page.id)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let active_monitors: Vec<&MonitorRow> =
        monitor_rows.iter().filter(|m| m.status != "paused").collect();

    let overall_status =
        if !active_monitors.is_empty() && active_monitors.iter().all(|m| m.status == "down") {
            "major_outage"
        } else if active_monitors.iter().any(|m| m.status == "down") || open_warning_count > 0 {
            "degraded"
        } else {
            "operational"
        };

    let incidents = incident_rows
        .into_iter()
        .map(|r| PublicStatusIncidentDto {
            id: r.id,
            monitor_id: r.monitor_id,
            monitor_name: r.monitor_name,
            kind: r.kind,
            summary: r.summary,
            started_at: r.started_at,
            resolved_at: r.resolved_at,
        })
        .collect();

    Ok(Json(PublicStatusResponseDto {
        app_name: state.config.app_name.clone(),
        status_page: PublicStatusPageMetaDto {
            slug: page.slug,
            title: page.title,
            description: page.description,
            custom_accent: page.custom_accent,
        },
        overall_status: overall_status.to_string(),
        overall_uptime_90d_pct,
        monitors,
        incidents,
    }))
}
