pub mod checker;
pub mod config;
pub mod db;
pub mod mailer;
pub mod models;
pub mod notifier;
pub mod routes;
pub mod scheduler;
pub mod security;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, HOST, ORIGIN};
use axum::http::{HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use sqlx::SqlitePool;
use tokio::sync::{Mutex, Semaphore};
use tower_http::compression::CompressionLayer;
use tower_http::trace::TraceLayer;
use url::Url;

use crate::checker::ensure_rustls_provider;
use crate::config::Config;
use crate::models::ApiError;
use crate::security::RateLimiter;

#[derive(Clone)]
pub struct AppState {
    pub pool: SqlitePool,
    pub config: Config,
    pub check_semaphore: Arc<Semaphore>,
    pub rate_limiter: Arc<RateLimiter>,
    pub email_auth_limiter: Arc<RateLimiter>,
    pub check_now_limiter: Arc<RateLimiter>,
    pub channel_test_limiter: Arc<RateLimiter>,
    pub heartbeat_limiter: Arc<RateLimiter>,
    pub monitor_locks: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>>,
}

pub async fn init_app_state(config: Config) -> Result<AppState, sqlx::Error> {
    ensure_rustls_provider();
    let pool = db::init_pool(&config.database_url).await?;
    for email in &config.admin_emails {
        sqlx::query("UPDATE users SET is_admin = 1, email_verified = 1 WHERE email = ?")
            .bind(email)
            .execute(&pool)
            .await?;
    }
    let permits = config.max_concurrent_checks.max(1);
    Ok(AppState {
        pool,
        config,
        check_semaphore: Arc::new(Semaphore::new(permits)),
        rate_limiter: Arc::new(RateLimiter::new(20, Duration::from_secs(60))),
        email_auth_limiter: Arc::new(RateLimiter::new(30, Duration::from_secs(900))),
        check_now_limiter: Arc::new(RateLimiter::new(60, Duration::from_secs(60))),
        channel_test_limiter: Arc::new(RateLimiter::new(10, Duration::from_secs(60))),
        heartbeat_limiter: Arc::new(RateLimiter::new(60, Duration::from_secs(60))),
        monitor_locks: Arc::new(Mutex::new(HashMap::new())),
    })
}

fn origin_matches_request(origin_str: &str, app_url: &str, host_header: Option<&str>) -> bool {
    let Ok(origin_url) = Url::parse(origin_str.trim()) else {
        return false;
    };
    let origin_scheme = origin_url.scheme();
    if origin_scheme != "http" && origin_scheme != "https" {
        return false;
    }
    let Some(origin_host) = origin_url.host_str() else {
        return false;
    };
    let origin_port = origin_url.port_or_known_default();

    if let Ok(cfg_url) = Url::parse(app_url.trim()) {
        if cfg_url.scheme() == origin_scheme
            && cfg_url
                .host_str()
                .map(|h| h.eq_ignore_ascii_case(origin_host))
                .unwrap_or(false)
            && cfg_url.port_or_known_default() == origin_port
        {
            return true;
        }
    }

    if let Some(host_val) = host_header {
        let host_trimmed = host_val.trim();
        let origin_authority = match origin_url.port() {
            Some(p) => format!("{origin_host}:{p}"),
            None => origin_host.to_string(),
        };
        if origin_authority.eq_ignore_ascii_case(host_trimmed)
            || origin_host.eq_ignore_ascii_case(host_trimmed)
        {
            return true;
        }
    }

    false
}

async fn security_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();

    let is_mutating = matches!(
        method,
        Method::POST | Method::PATCH | Method::PUT | Method::DELETE
    );
    let is_cookie_api =
        is_mutating && path.starts_with("/api/") && !path.starts_with("/api/heartbeat/");
    let has_bearer = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase().starts_with("bearer "))
        .unwrap_or(false);

    if is_cookie_api && !has_bearer {
        if let Some(sfs) = req
            .headers()
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
        {
            if sfs.trim().eq_ignore_ascii_case("cross-site") {
                return (
                    StatusCode::FORBIDDEN,
                    Json(ApiError::new("Cross-site request blocked")),
                )
                    .into_response();
            }
        }

        if let Some(origin_val) = req.headers().get(ORIGIN).and_then(|v| v.to_str().ok()) {
            let host_val = req.headers().get(HOST).and_then(|v| v.to_str().ok());
            if !origin_matches_request(origin_val, &state.config.app_url, host_val) {
                return (
                    StatusCode::FORBIDDEN,
                    Json(ApiError::new("Invalid request origin")),
                )
                    .into_response();
            }
        }
    }

    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=()"),
    );
    headers.insert(
        HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'unsafe-inline' https://static.cloudflareinsights.com; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' https://cloudflareinsights.com; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        ),
    );
    if state.config.is_https() {
        headers.insert(
            HeaderName::from_static("strict-transport-security"),
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    if path.starts_with("/api/") && !path.starts_with("/api/public/") && !headers.contains_key(CACHE_CONTROL) {
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }

    resp
}

pub fn build_router(state: AppState) -> Router {
    ensure_rustls_provider();

    Router::new()
        // Embedded UI & Public endpoints
        .route("/", get(routes::public::serve_landing))
        .route("/app", get(routes::public::serve_dashboard))
        .route("/login", get(routes::public::serve_dashboard))
        .route("/signup", get(routes::public::serve_dashboard))
        .route("/assets/hero.webp", get(routes::public::serve_hero_image))
        .route("/status/{slug}", get(routes::public::serve_status_page))
        .route("/health", get(routes::public::health))
        .route("/api/public/config", get(routes::public::public_config))
        .route("/api/public/status/{slug}", get(routes::public::public_status))
        .route(
            "/api/heartbeat/{token}",
            get(routes::public::heartbeat_ping).post(routes::public::heartbeat_ping),
        )
        // Auth endpoints
        .route("/verify-email", get(routes::auth::verify_email))
        .route("/api/auth/google", get(routes::auth::google_auth_start))
        .route(
            "/api/auth/google/callback",
            get(routes::auth::google_auth_callback),
        )
        .route("/api/auth/register", post(routes::auth::register))
        .route("/api/auth/login", post(routes::auth::login))
        .route("/api/auth/logout", post(routes::auth::logout))
        .route("/api/auth/me", get(routes::auth::me))
        .route("/api/auth/api-key", post(routes::auth::regenerate_api_key))
        .route(
            "/api/auth/resend-verification",
            post(routes::auth::resend_verification),
        )
        // Monitor endpoints
        .route(
            "/api/monitors",
            get(routes::monitors::list_monitors).post(routes::monitors::create_monitor),
        )
        .route(
            "/api/monitors/{id}",
            get(routes::monitors::get_monitor)
                .patch(routes::monitors::update_monitor)
                .delete(routes::monitors::delete_monitor),
        )
        .route(
            "/api/monitors/{id}/check-now",
            post(routes::monitors::check_now),
        )
        .route(
            "/api/monitors/{id}/toggle",
            post(routes::monitors::toggle_monitor),
        )
        // Incident endpoints
        .route("/api/incidents", get(routes::incidents::list_incidents))
        // Notification channel endpoints
        .route(
            "/api/channels",
            get(routes::channels::list_channels).post(routes::channels::create_channel),
        )
        .route(
            "/api/channels/{id}",
            patch(routes::channels::update_channel).delete(routes::channels::delete_channel),
        )
        .route(
            "/api/channels/{id}/test",
            post(routes::channels::test_channel),
        )
        // Status page endpoints
        .route(
            "/api/status-pages",
            get(routes::status_pages::list_status_pages)
                .post(routes::status_pages::create_status_page),
        )
        .route(
            "/api/status-pages/{id}",
            patch(routes::status_pages::update_status_page)
                .delete(routes::status_pages::delete_status_page),
        )
        // Admin endpoints
        .route("/api/admin/users", get(routes::admin::list_users))
        .route(
            "/api/admin/users/{id}",
            patch(routes::admin::update_user).delete(routes::admin::delete_user),
        )
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_middleware,
        ))
        .layer(CompressionLayer::new())
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
