use std::collections::HashMap;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, AUTHORIZATION, COOKIE, LOCATION};
use reqwest::{redirect, Method};
use rustls::pki_types::ServerName;
use scraper::{Html, Selector};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use x509_parser::prelude::*;

use crate::models::{format_utc_rfc3339, MonitorRow};
use crate::security::{sha256_hex, validate_target_url, ValidatedTarget};

pub const MAX_CHECK_BODY_BYTES: usize = 2 * 1024 * 1024;

pub async fn read_bounded_text(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<String, String> {
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("Failed reading response body: {e}"))?
    {
        let remaining = max_bytes.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        buf.extend_from_slice(&chunk[..take]);
        if buf.len() >= max_bytes {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

static RUSTLS_INIT: OnceLock<()> = OnceLock::new();

#[allow(deprecated)]
pub fn ensure_rustls_provider() {
    RUSTLS_INIT.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

#[derive(Debug, Clone)]
pub struct CheckOutcome {
    pub is_up: bool,
    pub status_code: Option<i64>,
    pub latency_ms: i64,
    pub error_message: Option<String>,
    pub ssl_days_remaining: Option<i64>,
    pub ssl_expires_at: Option<String>,
    pub content_hash: Option<String>,
    pub content_snippet: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebChangeSnapshot {
    pub content_hash: String,
    pub content_snippet: String,
}

pub fn validate_css_selector(css_selector: &str) -> Result<(), String> {
    let trimmed = css_selector.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    Selector::parse(trimmed).map(|_| ()).map_err(|e| format!("Invalid CSS selector: {e:?}"))
}

pub fn extract_web_change(
    html: &str,
    css_selector: Option<&str>,
) -> Result<WebChangeSnapshot, String> {
    let document = Html::parse_document(html);

    let raw_text = match css_selector.map(str::trim).filter(|s| !s.is_empty()) {
        Some(sel_str) => {
            let selector = Selector::parse(sel_str)
                .map_err(|e| format!("Invalid CSS selector '{sel_str}': {e:?}"))?;
            document
                .select(&selector)
                .flat_map(|el| el.text())
                .collect::<Vec<_>>()
                .join(" ")
        }
        None => {
            let body_sel = Selector::parse("body").expect("valid static body selector");
            if let Some(body) = document.select(&body_sel).next() {
                body.text().collect::<Vec<_>>().join(" ")
            } else {
                document.root_element().text().collect::<Vec<_>>().join(" ")
            }
        }
    };

    let normalized = raw_text.split_whitespace().collect::<Vec<_>>().join(" ");
    let content_hash = sha256_hex(normalized.as_bytes());
    let content_snippet: String = normalized.chars().take(500).collect();

    Ok(WebChangeSnapshot {
        content_hash,
        content_snippet,
    })
}

pub fn build_pinned_http_client(
    target: &ValidatedTarget,
    timeout: Duration,
) -> Result<reqwest::Client, String> {
    ensure_rustls_provider();
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(redirect::Policy::none())
        .timeout(timeout)
        .user_agent("PulseRust/0.1 (+https://github.com/pulserust)");

    if target.host.parse::<IpAddr>().is_err() && !target.resolved_addrs.is_empty() {
        builder = builder.resolve_to_addrs(&target.host, &target.resolved_addrs);
    }

    builder
        .build()
        .map_err(|e| format!("Failed to build HTTP client: {e}"))
}

pub async fn run_monitor_check(monitor: &MonitorRow, allow_private: bool) -> CheckOutcome {
    ensure_rustls_provider();
    let started = Instant::now();

    let Some(ref raw_url) = monitor.url else {
        return CheckOutcome {
            is_up: false,
            status_code: None,
            latency_ms: 0,
            error_message: Some("Monitor is missing target URL".to_string()),
            ssl_days_remaining: None,
            ssl_expires_at: None,
            content_hash: None,
            content_snippet: None,
        };
    };

    let timeout = Duration::from_millis(monitor.timeout_ms.clamp(100, 120_000) as u64);

    let mut current_validated = match validate_target_url(raw_url, allow_private).await {
        Ok(v) => v,
        Err(e) => {
            return CheckOutcome {
                is_up: false,
                status_code: None,
                latency_ms: started.elapsed().as_millis() as i64,
                error_message: Some(e.to_string()),
                ssl_days_remaining: None,
                ssl_expires_at: None,
                content_hash: None,
                content_snippet: None,
            };
        }
    };

    let mut custom_headers = HeaderMap::new();
    if let Ok(map) = serde_json::from_str::<HashMap<String, String>>(&monitor.headers_json) {
        for (k, v) in map {
            let key_trimmed = k.trim();
            if matches!(
                key_trimmed.to_ascii_lowercase().as_str(),
                "host"
                    | "content-length"
                    | "transfer-encoding"
                    | "connection"
                    | "proxy-authorization"
                    | "te"
                    | "upgrade"
            ) {
                continue;
            }
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_str(key_trimmed),
                HeaderValue::from_str(v.trim()),
            ) {
                custom_headers.insert(name, val);
            }
        }
    }

    let mut method =
        Method::from_str(monitor.method.trim().to_ascii_uppercase().as_str()).unwrap_or(Method::GET);

    let max_redirects = 5usize;
    let final_response = {
        let mut hops = 0usize;
        loop {
            let client = match build_pinned_http_client(&current_validated, timeout) {
                Ok(c) => c,
                Err(err) => {
                    return CheckOutcome {
                        is_up: false,
                        status_code: None,
                        latency_ms: started.elapsed().as_millis() as i64,
                        error_message: Some(err),
                        ssl_days_remaining: None,
                        ssl_expires_at: None,
                        content_hash: None,
                        content_snippet: None,
                    };
                }
            };

            let req = client
                .request(method.clone(), current_validated.url.clone())
                .headers(custom_headers.clone());

            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    return CheckOutcome {
                        is_up: false,
                        status_code: None,
                        latency_ms: started.elapsed().as_millis() as i64,
                        error_message: Some(format!("Request error: {e}")),
                        ssl_days_remaining: None,
                        ssl_expires_at: None,
                        content_hash: None,
                        content_snippet: None,
                    };
                }
            };

            let status_code = resp.status().as_u16();
            if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
                if hops >= max_redirects {
                    return CheckOutcome {
                        is_up: false,
                        status_code: Some(status_code as i64),
                        latency_ms: started.elapsed().as_millis() as i64,
                        error_message: Some("Too many redirects (max 5)".to_string()),
                        ssl_days_remaining: None,
                        ssl_expires_at: None,
                        content_hash: None,
                        content_snippet: None,
                    };
                }

                let Some(loc_val) = resp.headers().get(LOCATION).and_then(|v| v.to_str().ok())
                else {
                    break resp;
                };

                let next_url = match current_validated.url.join(loc_val.trim()) {
                    Ok(u) => u,
                    Err(e) => {
                        return CheckOutcome {
                            is_up: false,
                            status_code: Some(status_code as i64),
                            latency_ms: started.elapsed().as_millis() as i64,
                            error_message: Some(format!("Invalid redirect Location: {e}")),
                            ssl_days_remaining: None,
                            ssl_expires_at: None,
                            content_hash: None,
                            content_snippet: None,
                        };
                    }
                };

                let prev_origin = (
                    current_validated.url.scheme().to_string(),
                    current_validated.host.to_ascii_lowercase(),
                    current_validated.port,
                );
                current_validated = match validate_target_url(next_url.as_str(), allow_private).await
                {
                    Ok(v) => v,
                    Err(e) => {
                        return CheckOutcome {
                            is_up: false,
                            status_code: Some(status_code as i64),
                            latency_ms: started.elapsed().as_millis() as i64,
                            error_message: Some(format!("Redirect blocked: {e}")),
                            ssl_days_remaining: None,
                            ssl_expires_at: None,
                            content_hash: None,
                            content_snippet: None,
                        };
                    }
                };
                let next_origin = (
                    current_validated.url.scheme().to_string(),
                    current_validated.host.to_ascii_lowercase(),
                    current_validated.port,
                );
                if next_origin != prev_origin {
                    custom_headers.remove(AUTHORIZATION);
                    custom_headers.remove(COOKIE);
                }

                if matches!(status_code, 301 | 302 | 303) {
                    method = Method::GET;
                }
                hops += 1;
                continue;
            }

            break resp;
        }
    };

    let status_u16 = final_response.status().as_u16();
    let status_i64 = status_u16 as i64;
    let body_text = match read_bounded_text(final_response, MAX_CHECK_BODY_BYTES).await {
        Ok(t) => t,
        Err(e) => {
            return CheckOutcome {
                is_up: false,
                status_code: Some(status_i64),
                latency_ms: started.elapsed().as_millis() as i64,
                error_message: Some(e),
                ssl_days_remaining: None,
                ssl_expires_at: None,
                content_hash: None,
                content_snippet: None,
            };
        }
    };

    let latency_ms = started.elapsed().as_millis() as i64;

    let status_ok = if monitor.expected_status == 0 {
        (200..=299).contains(&status_u16)
    } else {
        status_u16 == monitor.expected_status as u16
    };

    let mut error_message = if !status_ok {
        Some(format!(
            "Unexpected HTTP status {status_u16} (expected {})",
            monitor.expected_status
        ))
    } else {
        None
    };

    let mut is_up = status_ok;

    if is_up {
        if let Some(ref kw) = monitor.keyword {
            if !kw.is_empty() {
                let contains = body_text.contains(kw.as_str());
                let invert = monitor.keyword_invert != 0;
                if !invert && !contains {
                    is_up = false;
                    error_message = Some(format!("Keyword '{kw}' not found in response body"));
                } else if invert && contains {
                    is_up = false;
                    error_message = Some(format!("Forbidden keyword '{kw}' found in response body"));
                }
            }
        }
    }

    let (mut content_hash, mut content_snippet) = (None, None);
    if is_up && monitor.monitor_type == "web_change" {
        match extract_web_change(&body_text, monitor.css_selector.as_deref()) {
            Ok(snap) => {
                content_hash = Some(snap.content_hash);
                content_snippet = Some(snap.content_snippet);
            }
            Err(e) => {
                is_up = false;
                error_message = Some(e);
            }
        }
    }

    let (ssl_days_remaining, ssl_expires_at) =
        if monitor.check_ssl != 0 && current_validated.url.scheme() == "https" {
            match inspect_ssl_certificate(&current_validated, timeout).await {
                Ok((days, expires_at)) => (Some(days), Some(expires_at)),
                Err(e) => {
                    tracing::debug!(
                        "SSL inspection failed for {}: {}",
                        current_validated.url,
                        e
                    );
                    (None, None)
                }
            }
        } else {
            (None, None)
        };

    CheckOutcome {
        is_up,
        status_code: Some(status_i64),
        latency_ms,
        error_message,
        ssl_days_remaining,
        ssl_expires_at,
        content_hash,
        content_snippet,
    }
}

async fn inspect_ssl_certificate(
    target: &ValidatedTarget,
    timeout: Duration,
) -> Result<(i64, String), String> {
    ensure_rustls_provider();

    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    #[allow(deprecated)]
    let tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| format!("TLS protocol config failed: {e}"))?
    .with_root_certificates(root_store)
    .with_no_client_auth();

    let connector = TlsConnector::from(Arc::new(tls_config));
    let server_name = ServerName::try_from(target.host.clone())
        .map_err(|e| format!("Invalid TLS server name '{}': {e}", target.host))?;

    let addr = target
        .resolved_addrs
        .first()
        .copied()
        .ok_or_else(|| "No resolved addresses for TLS check".to_string())?;

    let tcp_stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| "TCP connect timeout during SSL check".to_string())?
        .map_err(|e| format!("TCP connect failed during SSL check: {e}"))?;

    let tls_stream = tokio::time::timeout(timeout, connector.connect(server_name, tcp_stream))
        .await
        .map_err(|_| "TLS handshake timeout".to_string())?
        .map_err(|e| format!("TLS handshake failed: {e}"))?;

    let (_, conn) = tls_stream.get_ref();
    let certs = conn
        .peer_certificates()
        .ok_or_else(|| "No peer certificates returned".to_string())?;
    let leaf = certs
        .first()
        .ok_or_else(|| "Empty peer certificate chain".to_string())?;

    let (_, parsed) = parse_x509_certificate(leaf.as_ref())
        .map_err(|e| format!("Failed to parse X.509 certificate: {e}"))?;

    let not_after_ts = parsed.validity().not_after.timestamp();
    let expires_dt = DateTime::<Utc>::from_timestamp(not_after_ts, 0)
        .ok_or_else(|| "Certificate expiration timestamp out of range".to_string())?;
    let days_remaining = (expires_dt - Utc::now()).num_days();
    let expires_at = format_utc_rfc3339(expires_dt);

    Ok((days_remaining, expires_at))
}
