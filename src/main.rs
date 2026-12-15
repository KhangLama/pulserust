use std::net::SocketAddr;
use std::process::ExitCode;
use std::time::Duration;

use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

use pulserust::checker::ensure_rustls_provider;
use pulserust::config::Config;
use pulserust::{build_router, init_app_state, scheduler};

#[tokio::main]
async fn main() -> ExitCode {
    ensure_rustls_provider();

    if std::env::args().any(|arg| arg == "--healthcheck") {
        let port = std::env::var("PORT")
            .ok()
            .and_then(|v| v.trim().parse::<u16>().ok())
            .unwrap_or(8080);
        let url = format!("http://127.0.0.1:{port}/health");
        let client = match reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
        {
            Ok(c) => c,
            Err(_) => return ExitCode::from(1),
        };
        return match client.get(&url).send().await {
            Ok(resp) if resp.status().as_u16() == 200 => ExitCode::SUCCESS,
            _ => ExitCode::from(1),
        };
    }

    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("pulserust=info,tower_http=info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let config = Config::from_env();
    let port = config.port;

    tracing::info!(
        "Starting {} on 0.0.0.0:{} (registration={}, max_concurrent_checks={})",
        config.app_name,
        port,
        config.allow_registration,
        config.max_concurrent_checks
    );

    let state = match init_app_state(config).await {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("Failed to initialize application state: {e}");
            return ExitCode::from(1);
        }
    };

    scheduler::spawn_scheduler(state.clone());

    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    let listener = match TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!("Failed to bind {addr}: {e}");
            return ExitCode::from(1);
        }
    };

    let router = build_router(state);
    if let Err(e) = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    {
        tracing::error!("Server error: {e}");
        return ExitCode::from(1);
    }

    ExitCode::SUCCESS
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("Shutdown signal received");
}
