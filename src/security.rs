use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use argon2::password_hash::rand_core::OsRng as ArgonOsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::header::{AUTHORIZATION, COOKIE};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::sync::Mutex;
use url::Url;

use crate::config::Config;
use crate::models::{now_utc_rfc3339, ApiError, QuotasDto, UserRow};
use crate::AppState;

type HmacSha256 = Hmac<Sha256>;

pub const SESSION_COOKIE_NAME: &str = "pulserust_session";
pub const SESSION_TTL_SECS: i64 = 30 * 24 * 60 * 60; // 2592000
pub const MAX_PASSWORD_LEN: usize = 128;

static DUMMY_ARGON2_HASH: OnceLock<String> = OnceLock::new();

#[derive(Debug, Clone)]
pub struct ValidatedTarget {
    pub url: Url,
    pub host: String,
    pub port: u16,
    pub resolved_addrs: Vec<SocketAddr>,
}

#[derive(Debug, Error)]
pub enum SecurityError {
    #[error("Invalid URL: {0}")]
    InvalidUrl(String),
    #[error("Unsupported URL scheme; only http and https are allowed")]
    UnsupportedScheme,
    #[error("URL must not contain embedded credentials")]
    EmbeddedCredentials,
    #[error("URL is missing a host")]
    MissingHost,
    #[error("Target host or IP address is blocked by SSRF policy: {0}")]
    BlockedTarget(String),
    #[error("DNS resolution failed for host {0}: {1}")]
    DnsResolutionFailed(String, String),
}

pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 0 // 0.0.0.0/8
                || o[0] == 10 // 10.0.0.0/8
                || (o[0] == 100 && (64..=127).contains(&o[1])) // 100.64.0.0/10 (CGNAT)
                || o[0] == 127 // 127.0.0.0/8 (loopback)
                || (o[0] == 169 && o[1] == 254) // 169.254.0.0/16 (link-local / cloud metadata)
                || (o[0] == 172 && (16..=31).contains(&o[1])) // 172.16.0.0/12 (RFC1918)
                || (o[0] == 192 && o[1] == 168) // 192.168.0.0/16 (RFC1918)
                || o[0] >= 224 // 224.0.0.0/4 (multicast) & 240.0.0.0/4 (reserved/broadcast)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_forbidden_ip(IpAddr::V4(v4));
            }
            if let Some(v4) = v6.to_ipv4() {
                return is_forbidden_ip(IpAddr::V4(v4));
            }
            let segs = v6.segments();
            v6.is_unspecified() // ::
                || v6.is_loopback() // ::1
                || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local
                || (segs[0] & 0xff00) == 0xff00 // ff00::/8 multicast
        }
    }
}

pub async fn validate_target_url(
    raw_url: &str,
    allow_private: bool,
) -> Result<ValidatedTarget, SecurityError> {
    let url = Url::parse(raw_url.trim()).map_err(|e| SecurityError::InvalidUrl(e.to_string()))?;

    let scheme = url.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(SecurityError::UnsupportedScheme);
    }

    if !url.username().is_empty() || url.password().is_some() {
        return Err(SecurityError::EmbeddedCredentials);
    }

    let raw_host = url.host_str().ok_or(SecurityError::MissingHost)?;
    let clean_host = raw_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if clean_host.is_empty() {
        return Err(SecurityError::MissingHost);
    }

    let port = url
        .port_or_known_default()
        .ok_or_else(|| SecurityError::InvalidUrl("Missing port".to_string()))?;

    let host_lower = clean_host.trim_end_matches('.').to_ascii_lowercase();
    if !allow_private
        && (host_lower == "localhost"
            || host_lower.ends_with(".localhost")
            || host_lower == "metadata.google.internal"
            || host_lower.ends_with(".metadata.google.internal"))
    {
        return Err(SecurityError::BlockedTarget(clean_host));
    }

    let resolved_addrs = if let Ok(ip) = clean_host.parse::<IpAddr>() {
        if !allow_private && is_forbidden_ip(ip) {
            return Err(SecurityError::BlockedTarget(ip.to_string()));
        }
        vec![SocketAddr::new(ip, port)]
    } else {
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((clean_host.as_str(), port))
            .await
            .map_err(|e| SecurityError::DnsResolutionFailed(clean_host.clone(), e.to_string()))?
            .collect();

        if addrs.is_empty() {
            return Err(SecurityError::DnsResolutionFailed(
                clean_host.clone(),
                "no addresses returned".to_string(),
            ));
        }

        if !allow_private {
            for addr in &addrs {
                if is_forbidden_ip(addr.ip()) {
                    return Err(SecurityError::BlockedTarget(format!(
                        "{} resolved to forbidden IP {}",
                        clean_host,
                        addr.ip()
                    )));
                }
            }
        }
        addrs
    };

    Ok(ValidatedTarget {
        url,
        host: clean_host,
        port,
        resolved_addrs,
    })
}

pub fn hash_password(password: &str) -> Result<String, String> {
    let salt = SaltString::generate(&mut ArgonOsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| format!("Password hashing failed: {e}"))
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Performs an Argon2id verification against a dummy hash so logins for unknown
/// emails take comparable time to real accounts, mitigating user enumeration.
pub fn verify_dummy_password(password: &str) {
    let dummy_hash = DUMMY_ARGON2_HASH.get_or_init(|| {
        hash_password("pulserust-dummy-timing-password")
            .unwrap_or_else(|_| "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string())
    });
    let _ = verify_password(password, dummy_hash);
}

pub fn validate_telegram_bot_token(token: &str) -> Result<(), String> {
    let trimmed = token.trim();
    let Some((bot_id, secret)) = trimmed.split_once(':') else {
        return Err("Invalid Telegram bot_token format".to_string());
    };
    if secret.contains(':') {
        return Err("Invalid Telegram bot_token format".to_string());
    }
    if !(5..=20).contains(&bot_id.len()) || !bot_id.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Invalid Telegram bot_token bot ID".to_string());
    }
    if !(20..=100).contains(&secret.len())
        || !secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err("Invalid Telegram bot_token secret".to_string());
    }
    Ok(())
}

pub fn validate_telegram_chat_id(chat_id: &str) -> Result<(), String> {
    let trimmed = chat_id.trim();
    if let Some(username) = trimmed.strip_prefix('@') {
        if !(3..=64).contains(&username.len())
            || !username
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err("Invalid Telegram channel @username chat_id".to_string());
        }
        return Ok(());
    }

    let digits = trimmed.strip_prefix('-').unwrap_or(trimmed);
    if !(1..=25).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Invalid Telegram numeric chat_id".to_string());
    }
    Ok(())
}

pub async fn validate_discord_webhook_url(
    raw_url: &str,
    allow_private: bool,
) -> Result<ValidatedTarget, String> {
    let validated = validate_target_url(raw_url, allow_private)
        .await
        .map_err(|e| e.to_string())?;
    if !allow_private {
        let host = validated.host.to_ascii_lowercase();
        let allowed_host = host == "discord.com"
            || host == "discordapp.com"
            || host.ends_with(".discord.com")
            || host.ends_with(".discordapp.com");
        if !allowed_host || !validated.url.path().starts_with("/api/webhooks/") {
            return Err(
                "Discord webhook_url must target discord.com/api/webhooks/...".to_string(),
            );
        }
    }
    Ok(validated)
}

pub fn generate_random_hex(num_bytes: usize) -> String {
    let mut bytes = vec![0u8; num_bytes];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

pub fn hmac_sha256_hex(secret: &str, data: &[u8]) -> String {
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts keys of any length");
    mac.update(data);
    hex::encode(mac.finalize().into_bytes())
}

pub fn verify_hmac_sha256_hex(secret: &str, data: &[u8], provided_hex: &str) -> bool {
    let Ok(sig_bytes) = hex::decode(provided_hex.trim()) else {
        return false;
    };
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts keys of any length");
    mac.update(data);
    mac.verify_slice(&sig_bytes).is_ok()
}

pub fn create_signed_session_cookie_value(raw_token: &str, secret: &str) -> String {
    let sig = hmac_sha256_hex(secret, raw_token.as_bytes());
    format!("{raw_token}.{sig}")
}

pub fn parse_and_verify_session_cookie(cookie_value: &str, secret: &str) -> Option<String> {
    let (raw_token, sig) = cookie_value.split_once('.')?;
    if raw_token.is_empty() || sig.is_empty() {
        return None;
    }
    if verify_hmac_sha256_hex(secret, raw_token.as_bytes(), sig) {
        Some(raw_token.to_string())
    } else {
        None
    }
}

const OAUTH_STATE_COOKIE_NAME: &str = "pr_oauth_state";
const OAUTH_STATE_TTL_SECS: i64 = 600;

pub fn build_cookie_header(
    name: &str,
    cookie_value: &str,
    max_age_secs: Option<i64>,
    is_https: bool,
) -> String {
    let mut cookie = match max_age_secs {
        Some(ttl) => format!("{name}={cookie_value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={ttl}"),
        None => format!("{name}={cookie_value}; Path=/; HttpOnly; SameSite=Lax"),
    };
    if is_https {
        cookie.push_str("; Secure");
    }
    cookie
}

pub fn extract_cookie_value(headers: &HeaderMap, target_name: &str) -> Option<String> {
    for val in headers.get_all(COOKIE) {
        let Ok(s) = val.to_str() else { continue };
        for pair in s.split(';') {
            let trimmed = pair.trim();
            if let Some((name, v)) = trimmed.split_once('=') {
                if name.trim() == target_name {
                    return Some(v.trim().to_string());
                }
            }
        }
    }
    None
}

pub fn build_set_session_cookie_header(cookie_value: &str, is_https: bool) -> String {
    build_cookie_header(
        SESSION_COOKIE_NAME,
        cookie_value,
        Some(SESSION_TTL_SECS),
        is_https,
    )
}

pub fn build_clear_session_cookie_header(is_https: bool) -> String {
    build_cookie_header(SESSION_COOKIE_NAME, "", Some(0), is_https)
}

pub fn extract_session_cookie_value(headers: &HeaderMap) -> Option<String> {
    extract_cookie_value(headers, SESSION_COOKIE_NAME)
}

pub fn build_set_oauth_state_cookie_header(state_val: &str, is_https: bool) -> String {
    build_cookie_header(
        OAUTH_STATE_COOKIE_NAME,
        state_val,
        Some(OAUTH_STATE_TTL_SECS),
        is_https,
    )
}

pub fn build_clear_oauth_state_cookie_header(is_https: bool) -> String {
    build_cookie_header(OAUTH_STATE_COOKIE_NAME, "", Some(0), is_https)
}

pub fn extract_oauth_state_cookie_value(headers: &HeaderMap) -> Option<String> {
    extract_cookie_value(headers, OAUTH_STATE_COOKIE_NAME)
}

pub fn create_signed_oauth_state(secret: &str) -> String {
    let nonce = generate_random_hex(16);
    let exp = chrono::Utc::now().timestamp() + OAUTH_STATE_TTL_SECS;
    let payload = format!("{nonce}.{exp}");
    let sig = hmac_sha256_hex(secret, payload.as_bytes());
    format!("{payload}.{sig}")
}

pub fn verify_signed_oauth_state(state_val: &str, secret: &str) -> bool {
    let mut parts = state_val.splitn(3, '.');
    let Some(nonce) = parts.next() else {
        return false;
    };
    let Some(exp_str) = parts.next() else {
        return false;
    };
    let Some(sig_hex) = parts.next() else {
        return false;
    };
    if nonce.len() < 16 || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let Ok(exp) = exp_str.parse::<i64>() else {
        return false;
    };
    if chrono::Utc::now().timestamp() > exp {
        return false;
    }
    let payload = format!("{nonce}.{exp_str}");
    verify_hmac_sha256_hex(secret, payload.as_bytes(), sig_hex)
}

pub fn generate_api_key() -> (String, String, String) {
    let full_key = format!("pr_{}", generate_random_hex(16));
    let prefix: String = full_key.chars().take(11).collect();
    let hash = sha256_hex(full_key.as_bytes());
    (full_key, prefix, hash)
}

pub fn quotas_for_plan(plan: &str, config: &Config) -> QuotasDto {
    if config.self_hosted_unlimited {
        return QuotasDto {
            max_monitors: 10_000,
            min_interval_secs: 10,
            raw_retention_days: config.raw_retention_days.max(30),
        };
    }

    match plan {
        "pro" => QuotasDto {
            max_monitors: 100,
            min_interval_secs: 30,
            raw_retention_days: config.raw_retention_days.max(30),
        },
        _ => QuotasDto {
            max_monitors: 5,
            min_interval_secs: 60,
            raw_retention_days: config.raw_retention_days.min(7).max(1),
        },
    }
}

#[derive(Debug, Clone)]
pub struct AuthUser {
    pub id: String,
    pub email: String,
    pub plan: String,
    pub api_key_prefix: Option<String>,
    pub is_admin: bool,
    pub is_disabled: bool,
    pub email_verified: bool,
    pub created_at: String,
}

impl From<UserRow> for AuthUser {
    fn from(u: UserRow) -> Self {
        Self {
            id: u.id,
            email: u.email,
            plan: u.plan,
            api_key_prefix: u.api_key_prefix,
            is_admin: u.is_admin != 0,
            is_disabled: u.is_disabled != 0,
            email_verified: u.email_verified != 0,
            created_at: u.created_at,
        }
    }
}

impl AuthUser {
    pub fn to_user_dto(&self) -> crate::models::UserDto {
        crate::models::UserDto {
            id: self.id.clone(),
            email: self.email.clone(),
            plan: self.plan.clone(),
            api_key_prefix: self.api_key_prefix.clone(),
            is_admin: self.is_admin,
            is_disabled: self.is_disabled,
            email_verified: self.email_verified,
            created_at: self.created_at.clone(),
        }
    }
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = (StatusCode, Json<ApiError>);

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let unauthorized = || {
            (
                StatusCode::UNAUTHORIZED,
                Json(ApiError::new("Unauthorized")),
            )
        };
        let disabled_err = || {
            (
                StatusCode::FORBIDDEN,
                Json(ApiError::new("Account is disabled")),
            )
        };

        // 1. Check Authorization: Bearer pr_...
        if let Some(auth_header) = parts.headers.get(AUTHORIZATION) {
            let auth_str = auth_header.to_str().map_err(|_| unauthorized())?;
            if let Some(token) = auth_str
                .strip_prefix("Bearer ")
                .or_else(|| auth_str.strip_prefix("bearer "))
            {
                let token = token.trim();
                if token.starts_with("pr_") {
                    let key_hash = sha256_hex(token.as_bytes());
                    let user: Option<UserRow> = sqlx::query_as(
                        "SELECT id, email, password_hash, plan, api_key_hash, api_key_prefix, is_admin, is_disabled, email_verified, created_at FROM users WHERE api_key_hash = ?",
                    )
                    .bind(&key_hash)
                    .fetch_optional(&state.pool)
                    .await
                    .map_err(|_| unauthorized())?;

                    let user = user.ok_or_else(unauthorized)?;
                    if user.is_disabled != 0 {
                        return Err(disabled_err());
                    }
                    return Ok(AuthUser::from(user));
                }
            }
            return Err(unauthorized());
        }

        // 2. Check pulserust_session cookie
        let cookie_val = extract_session_cookie_value(&parts.headers).ok_or_else(unauthorized)?;
        let raw_token =
            parse_and_verify_session_cookie(&cookie_val, &state.config.app_secret)
                .ok_or_else(unauthorized)?;
        let token_hash = sha256_hex(raw_token.as_bytes());
        let now = now_utc_rfc3339();

        let user: Option<UserRow> = sqlx::query_as(
            "SELECT u.id, u.email, u.password_hash, u.plan, u.api_key_hash, u.api_key_prefix, u.is_admin, u.is_disabled, u.email_verified, u.created_at \
             FROM sessions s \
             INNER JOIN users u ON u.id = s.user_id \
             WHERE s.token_hash = ? AND s.expires_at > ?",
        )
        .bind(&token_hash)
        .bind(&now)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| unauthorized())?;

        let user = user.ok_or_else(unauthorized)?;
        if user.is_disabled != 0 {
            return Err(disabled_err());
        }
        Ok(AuthUser::from(user))
    }
}

#[derive(Debug, Clone)]
pub struct AdminUser(pub AuthUser);

impl FromRequestParts<AppState> for AdminUser {
    type Rejection = (StatusCode, Json<ApiError>);

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let user = AuthUser::from_request_parts(parts, state).await?;
        if !user.is_admin {
            return Err((
                StatusCode::FORBIDDEN,
                Json(ApiError::new("Admin access required")),
            ));
        }
        Ok(AdminUser(user))
    }
}

pub struct RateLimiter {
    window: Duration,
    max_requests: usize,
    buckets: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl RateLimiter {
    pub fn new(max_requests: usize, window: Duration) -> Self {
        Self {
            window,
            max_requests,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    pub async fn check(&self, client_key: &str) -> bool {
        let now = Instant::now();
        let mut guard = self.buckets.lock().await;

        // Bound map size passively when needed
        if guard.len() > 10_000 {
            guard.retain(|_, dq| {
                dq.back()
                    .map(|t| now.duration_since(*t) < self.window)
                    .unwrap_or(false)
            });
        }

        let deque = guard.entry(client_key.to_string()).or_default();
        while let Some(&front) = deque.front() {
            if now.duration_since(front) >= self.window {
                deque.pop_front();
            } else {
                break;
            }
        }

        if deque.len() >= self.max_requests {
            false
        } else {
            deque.push_back(now);
            true
        }
    }
}

pub fn extract_client_ip(
    headers: &HeaderMap,
    connect_info: Option<&ConnectInfo<SocketAddr>>,
) -> String {
    if let Some(cf_ip) = headers.get("cf-connecting-ip").and_then(|v| v.to_str().ok()) {
        let trimmed = cf_ip.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Some(xri) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        let trimmed = xri.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(last) = xff
            .split(',')
            .rev()
            .map(str::trim)
            .find(|s| !s.is_empty())
        {
            return last.to_string();
        }
    }
    connect_info
        .map(|ci| ci.0.ip().to_string())
        .unwrap_or_else(|| "local".to_string())
}

#[derive(Debug, Clone)]
pub struct OptionalClientIp(pub String);

impl<S> FromRequestParts<S> for OptionalClientIp
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let connect_info = ConnectInfo::<SocketAddr>::from_request_parts(parts, state)
            .await
            .ok();
        Ok(OptionalClientIp(extract_client_ip(
            &parts.headers,
            connect_info.as_ref(),
        )))
    }
}
