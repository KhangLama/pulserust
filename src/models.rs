use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::FromRow;
use std::collections::HashMap;

pub const MAX_INTERVAL_SECS: i64 = 86_400;

pub fn now_utc_rfc3339() -> String {
    format_utc_rfc3339(Utc::now())
}

pub fn format_utc_rfc3339(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Secs, true)
}

pub fn format_hour_bucket(dt: DateTime<Utc>) -> String {
    dt.format("%Y-%m-%dT%H:00:00Z").to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiError {
    pub error: String,
}

impl ApiError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self { error: msg.into() }
    }
}

#[derive(Debug, Clone, FromRow, Serialize, Deserialize)]
pub struct UserRow {
    pub id: String,
    pub email: String,
    pub password_hash: String,
    pub plan: String,
    pub api_key_hash: Option<String>,
    pub api_key_prefix: Option<String>,
    pub is_admin: i64,
    pub is_disabled: i64,
    pub email_verified: i64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserDto {
    pub id: String,
    pub email: String,
    pub plan: String,
    pub api_key_prefix: Option<String>,
    pub is_admin: bool,
    pub is_disabled: bool,
    pub email_verified: bool,
    pub created_at: String,
}

impl From<&UserRow> for UserDto {
    fn from(u: &UserRow) -> Self {
        Self {
            id: u.id.clone(),
            email: u.email.clone(),
            plan: u.plan.clone(),
            api_key_prefix: u.api_key_prefix.clone(),
            is_admin: u.is_admin != 0,
            is_disabled: u.is_disabled != 0,
            email_verified: u.email_verified != 0,
            created_at: u.created_at.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminUserItemDto {
    pub id: String,
    pub email: String,
    pub plan: String,
    pub is_admin: bool,
    pub is_disabled: bool,
    pub monitor_count: i64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminStatsDto {
    pub total_users: i64,
    pub pro_users: i64,
    pub disabled_users: i64,
    pub total_monitors: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuotasDto {
    pub max_monitors: i64,
    pub min_interval_secs: i64,
    pub raw_retention_days: i64,
}

#[derive(Debug, Clone, FromRow, Serialize, Deserialize)]
pub struct MonitorRow {
    pub id: String,
    pub user_id: String,
    pub name: String,
    pub monitor_type: String,
    pub url: Option<String>,
    pub method: String,
    pub headers_json: String,
    pub expected_status: i64,
    pub keyword: Option<String>,
    pub keyword_invert: i64,
    pub css_selector: Option<String>,
    pub last_content_hash: Option<String>,
    pub last_content_snippet: Option<String>,
    pub heartbeat_token: Option<String>,
    pub interval_secs: i64,
    pub timeout_ms: i64,
    pub confirm_retries: i64,
    pub check_ssl: i64,
    pub ssl_warn_days: i64,
    pub ssl_days_remaining: Option<i64>,
    pub ssl_expires_at: Option<String>,
    pub status: String,
    pub consecutive_failures: i64,
    pub last_checked_at: Option<String>,
    pub last_latency_ms: Option<i64>,
    pub next_check_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecentCheckDto {
    pub is_up: bool,
    pub latency_ms: i64,
    pub checked_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencyStatsDto {
    pub p50_ms: Option<i64>,
    pub p95_ms: Option<i64>,
    pub max_ms: Option<i64>,
    pub min_ms: Option<i64>,
    pub sample_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorDto {
    pub id: String,
    pub name: String,
    pub monitor_type: String,
    pub url: Option<String>,
    pub method: String,
    pub headers: HashMap<String, String>,
    pub expected_status: i64,
    pub keyword: Option<String>,
    pub keyword_invert: bool,
    pub css_selector: Option<String>,
    pub last_content_hash: Option<String>,
    pub last_content_snippet: Option<String>,
    pub heartbeat_token: Option<String>,
    pub interval_secs: i64,
    pub timeout_ms: i64,
    pub confirm_retries: i64,
    pub check_ssl: bool,
    pub ssl_warn_days: i64,
    pub ssl_days_remaining: Option<i64>,
    pub ssl_expires_at: Option<String>,
    pub status: String,
    pub consecutive_failures: i64,
    pub last_checked_at: Option<String>,
    pub last_latency_ms: Option<i64>,
    pub next_check_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub channel_ids: Vec<String>,
    pub recent_latencies: Vec<i64>,
    pub recent_checks: Vec<RecentCheckDto>,
}

impl MonitorDto {
    pub fn from_row(
        row: &MonitorRow,
        channel_ids: Vec<String>,
        recent_latencies: Vec<i64>,
        recent_checks: Vec<RecentCheckDto>,
    ) -> Self {
        let headers: HashMap<String, String> =
            serde_json::from_str(&row.headers_json).unwrap_or_default();
        Self {
            id: row.id.clone(),
            name: row.name.clone(),
            monitor_type: row.monitor_type.clone(),
            url: row.url.clone(),
            method: row.method.clone(),
            headers,
            expected_status: row.expected_status,
            keyword: row.keyword.clone(),
            keyword_invert: row.keyword_invert != 0,
            css_selector: row.css_selector.clone(),
            last_content_hash: row.last_content_hash.clone(),
            last_content_snippet: row.last_content_snippet.clone(),
            heartbeat_token: row.heartbeat_token.clone(),
            interval_secs: row.interval_secs,
            timeout_ms: row.timeout_ms,
            confirm_retries: row.confirm_retries,
            check_ssl: row.check_ssl != 0,
            ssl_warn_days: row.ssl_warn_days,
            ssl_days_remaining: row.ssl_days_remaining,
            ssl_expires_at: row.ssl_expires_at.clone(),
            status: row.status.clone(),
            consecutive_failures: row.consecutive_failures,
            last_checked_at: row.last_checked_at.clone(),
            last_latency_ms: row.last_latency_ms,
            next_check_at: row.next_check_at.clone(),
            created_at: row.created_at.clone(),
            updated_at: row.updated_at.clone(),
            channel_ids,
            recent_latencies,
            recent_checks,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorSummaryDto {
    pub total: i64,
    pub up: i64,
    pub down: i64,
    pub paused: i64,
    pub pending: i64,
    pub avg_latency_ms: Option<i64>,
    pub active_incidents: i64,
}

#[derive(Debug, Clone, FromRow, Serialize, Deserialize)]
pub struct CheckResultRow {
    pub id: i64,
    pub monitor_id: String,
    pub status_code: Option<i64>,
    pub is_up: i64,
    pub latency_ms: i64,
    pub error_message: Option<String>,
    pub checked_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckResultDto {
    pub id: i64,
    pub monitor_id: String,
    pub status_code: Option<i64>,
    pub is_up: bool,
    pub latency_ms: i64,
    pub error_message: Option<String>,
    pub checked_at: String,
}

impl From<&CheckResultRow> for CheckResultDto {
    fn from(r: &CheckResultRow) -> Self {
        Self {
            id: r.id,
            monitor_id: r.monitor_id.clone(),
            status_code: r.status_code,
            is_up: r.is_up != 0,
            latency_ms: r.latency_ms,
            error_message: r.error_message.clone(),
            checked_at: r.checked_at.clone(),
        }
    }
}

#[derive(Debug, Clone, FromRow, Serialize, Deserialize)]
pub struct HourlyRollupRow {
    pub monitor_id: String,
    pub hour_bucket: String,
    pub total_checks: i64,
    pub up_checks: i64,
    pub avg_latency_ms: f64,
    pub min_latency_ms: i64,
    pub max_latency_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HourlyRollupDto {
    pub monitor_id: String,
    pub hour_bucket: String,
    pub total_checks: i64,
    pub up_checks: i64,
    pub avg_latency_ms: f64,
    pub min_latency_ms: i64,
    pub max_latency_ms: i64,
}

impl From<&HourlyRollupRow> for HourlyRollupDto {
    fn from(r: &HourlyRollupRow) -> Self {
        Self {
            monitor_id: r.monitor_id.clone(),
            hour_bucket: r.hour_bucket.clone(),
            total_checks: r.total_checks,
            up_checks: r.up_checks,
            avg_latency_ms: r.avg_latency_ms,
            min_latency_ms: r.min_latency_ms,
            max_latency_ms: r.max_latency_ms,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DailyBarDto {
    pub date: String,
    pub uptime_pct: Option<f64>,
    pub total_checks: i64,
    pub status: String,
}

#[derive(Debug, Clone, FromRow, Serialize, Deserialize)]
pub struct IncidentRow {
    pub id: String,
    pub monitor_id: String,
    pub kind: String,
    pub summary: String,
    pub diff_before: Option<String>,
    pub diff_after: Option<String>,
    pub started_at: String,
    pub resolved_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncidentDto {
    pub id: String,
    pub monitor_id: String,
    pub kind: String,
    pub summary: String,
    pub diff_before: Option<String>,
    pub diff_after: Option<String>,
    pub started_at: String,
    pub resolved_at: Option<String>,
}

impl From<&IncidentRow> for IncidentDto {
    fn from(r: &IncidentRow) -> Self {
        Self {
            id: r.id.clone(),
            monitor_id: r.monitor_id.clone(),
            kind: r.kind.clone(),
            summary: r.summary.clone(),
            diff_before: r.diff_before.clone(),
            diff_after: r.diff_after.clone(),
            started_at: r.started_at.clone(),
            resolved_at: r.resolved_at.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserIncidentDto {
    pub id: String,
    pub monitor_id: String,
    pub monitor_name: String,
    pub monitor_type: String,
    pub kind: String,
    pub summary: String,
    pub diff_before: Option<String>,
    pub diff_after: Option<String>,
    pub started_at: String,
    pub resolved_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListIncidentsResponse {
    pub incidents: Vec<UserIncidentDto>,
}

#[derive(Debug, Clone, FromRow, Serialize, Deserialize)]
pub struct NotificationChannelRow {
    pub id: String,
    pub user_id: String,
    pub name: String,
    pub channel_type: String,
    pub config_json: String,
    pub enabled: i64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelDto {
    pub id: String,
    pub name: String,
    pub channel_type: String,
    pub config: Value,
    pub enabled: bool,
    pub created_at: String,
}

fn mask_secret_tail(secret: &str) -> String {
    let trimmed = secret.trim();
    if trimmed.len() >= 8 {
        let tail: String = trimmed.chars().rev().take(4).collect::<String>().chars().rev().collect();
        format!("****{tail}")
    } else {
        "****".to_string()
    }
}

fn mask_discord_webhook_url(raw: &str) -> String {
    if let Some(idx) = raw.find("/api/webhooks/") {
        let prefix_end = idx + "/api/webhooks/".len();
        let rest = &raw[prefix_end..];
        if let Some(slash) = rest.find('/') {
            let webhook_id = &rest[..slash];
            return format!("{}{webhook_id}/****", &raw[..prefix_end]);
        }
    }
    mask_secret_tail(raw)
}

impl From<&NotificationChannelRow> for ChannelDto {
    fn from(r: &NotificationChannelRow) -> Self {
        let mut config: Value =
            serde_json::from_str(&r.config_json).unwrap_or_else(|_| serde_json::json!({}));
        if let Some(obj) = config.as_object_mut() {
            match r.channel_type.as_str() {
                "telegram" => {
                    if let Some(tok) = obj
                        .get("bot_token")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_string())
                    {
                        obj.insert("bot_token".to_string(), Value::String(mask_secret_tail(&tok)));
                        obj.insert("has_bot_token".to_string(), Value::Bool(true));
                    }
                }
                "webhook" => {
                    if obj
                        .get("secret")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .map(|s| !s.is_empty())
                        .unwrap_or(false)
                    {
                        obj.insert("secret".to_string(), Value::String("********".to_string()));
                        obj.insert("has_secret".to_string(), Value::Bool(true));
                    }
                }
                "discord" => {
                    if let Some(url) = obj
                        .get("webhook_url")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_string())
                    {
                        obj.insert(
                            "webhook_url".to_string(),
                            Value::String(mask_discord_webhook_url(&url)),
                        );
                        obj.insert("has_webhook_url".to_string(), Value::Bool(true));
                    }
                }
                _ => {}
            }
        }
        Self {
            id: r.id.clone(),
            name: r.name.clone(),
            channel_type: r.channel_type.clone(),
            config,
            enabled: r.enabled != 0,
            created_at: r.created_at.clone(),
        }
    }
}

#[derive(Debug, Clone, FromRow, Serialize, Deserialize)]
pub struct StatusPageRow {
    pub id: String,
    pub user_id: String,
    pub slug: String,
    pub title: String,
    pub description: String,
    pub custom_accent: String,
    pub is_public: i64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusPageDto {
    pub id: String,
    pub slug: String,
    pub title: String,
    pub description: String,
    pub custom_accent: String,
    pub is_public: bool,
    pub monitor_ids: Vec<String>,
    pub created_at: String,
}

impl StatusPageDto {
    pub fn from_row(row: &StatusPageRow, monitor_ids: Vec<String>) -> Self {
        Self {
            id: row.id.clone(),
            slug: row.slug.clone(),
            title: row.title.clone(),
            description: row.description.clone(),
            custom_accent: row.custom_accent.clone(),
            is_public: row.is_public != 0,
            monitor_ids,
            created_at: row.created_at.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicStatusPageMetaDto {
    pub slug: String,
    pub title: String,
    pub description: String,
    pub custom_accent: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicStatusMonitorDto {
    pub id: String,
    pub name: String,
    pub monitor_type: String,
    pub status: String,
    pub last_latency_ms: Option<i64>,
    pub last_checked_at: Option<String>,
    pub uptime_90d_pct: f64,
    pub daily_bars: Vec<DailyBarDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicStatusIncidentDto {
    pub id: String,
    pub monitor_id: String,
    pub monitor_name: String,
    pub kind: String,
    pub summary: String,
    pub started_at: String,
    pub resolved_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicStatusResponseDto {
    pub app_name: String,
    pub status_page: PublicStatusPageMetaDto,
    pub overall_status: String,
    pub overall_uptime_90d_pct: f64,
    pub monitors: Vec<PublicStatusMonitorDto>,
    pub incidents: Vec<PublicStatusIncidentDto>,
}
