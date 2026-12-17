pub mod checker;
pub mod config;
pub mod db;
pub mod models;
pub mod notifier;
pub mod routes;
pub mod scheduler;
pub mod security;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::DefaultBodyLimit;
use axum::routing::{delete, get, patch, post};
use axum::Router;
use sqlx::SqlitePool;
use tokio::sync::{Mutex, Semaphore};
use tower_http::compression::CompressionLayer;
use tower_http::trace::TraceLayer;

use crate::checker::ensure_rustls_provider;
use crate::config::Config;
use crate::security::RateLimiter;

#[derive(Clone)]
pub struct AppState {
    pub pool: SqlitePool,
    pub config: Config,
    pub check_semaphore: Arc<Semaphore>,
    pub rate_limiter: Arc<RateLimiter>,
    pub monitor_locks: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>>,
}

pub async fn init_app_state(config: Config) -> Result<AppState, sqlx::Error> {
    ensure_rustls_provider();
    let pool = db::init_pool(&config.database_url).await?;
    for email in &config.admin_emails {
        sqlx::query("UPDATE users SET is_admin = 1 WHERE email = ?")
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
        monitor_locks: Arc::new(Mutex::new(HashMap::new())),
    })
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
        .route("/api/auth/register", post(routes::auth::register))
        .route("/api/auth/login", post(routes::auth::login))
        .route("/api/auth/logout", post(routes::auth::logout))
        .route("/api/auth/me", get(routes::auth::me))
        .route("/api/auth/api-key", post(routes::auth::regenerate_api_key))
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
        .route("/api/channels/{id}", delete(routes::channels::delete_channel))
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
        .layer(CompressionLayer::new())
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
