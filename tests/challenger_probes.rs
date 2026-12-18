use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::response::Redirect;
use axum::routing::get;
use axum::Router;
use chrono::{Duration as ChronoDuration, Utc};
use pulserust::checker::run_monitor_check;
use pulserust::config::{Config, DEFAULT_DEV_SECRET};
use pulserust::models::{format_hour_bucket, format_utc_rfc3339, MonitorRow};
use pulserust::routes::compute_daily_bars_and_uptime;
use pulserust::scheduler::run_maintenance_once;
use pulserust::security::{is_forbidden_ip, validate_target_url};
use pulserust::{build_router, init_app_state};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tower::ServiceExt;
use uuid::Uuid;

fn make_test_config(
    database_url: &str,
    allow_private_targets: bool,
    allow_registration: bool,
) -> Config {
    Config {
        port: 0,
        database_url: database_url.to_string(),
        app_name: "PulseRust".to_string(),
        app_url: "http://localhost:8080".to_string(),
        app_secret: DEFAULT_DEV_SECRET.to_string(),
        allow_registration,
        max_concurrent_checks: 16,
        raw_retention_days: 7,
        allow_private_targets: false,
        admin_emails: Vec::new(),
        self_hosted_unlimited: false,
        contact_url: "mailto:lamminhkhang123a@gmail.com?subject=PulseRust%20Pro%20Upgrade"
            .to_string(),
        repo_url: "https://github.com/KhangLama/pulserust".to_string(),
        resend_api_key: None,
        mail_from: "Pulse <noreply@khanglam.id.vn>".to_string(),
        require_email_verification: false,
        google_client_id: None,
        google_client_secret: None,
    }
    .with_allow_private_targets_for_test(allow_private_targets)
}

async fn setup_mem_app(
    allow_private_targets: bool,
    allow_registration: bool,
) -> (pulserust::AppState, Router) {
    let cfg = make_test_config("sqlite://:memory:", allow_private_targets, allow_registration);
    let state = init_app_state(cfg).await.expect("init test app state");
    let router = build_router(state.clone());
    (state, router)
}

async fn send_json_with_headers(
    app: &Router,
    method: &str,
    uri: &str,
    extra_headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let req = match body {
        Some(val) => builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(val.to_string()))
            .expect("build json request"),
        None => builder.body(Body::empty()).expect("build empty request"),
    };
    let resp = app.clone().oneshot(req).await.expect("oneshot request");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .expect("read body")
        .to_vec();
    let json_val: Value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes).to_string() }));
    (status, headers, json_val)
}

fn extract_cookie_pair(headers: &HeaderMap) -> String {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .next()
        .and_then(|s| s.split(';').next())
        .expect("Set-Cookie header")
        .trim()
        .to_string()
}

async fn register_user(app: &Router, email: &str, password: &str) -> (String, String) {
    let (status, headers, body) = send_json_with_headers(
        app,
        "POST",
        "/api/auth/register",
        &[],
        Some(json!({ "email": email, "password": password })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "register failed: {body}");
    let cookie = extract_cookie_pair(&headers);
    let user_id = body["user"]["id"].as_str().unwrap().to_string();
    (cookie, user_id)
}

#[tokio::test]
async fn ssrf_edge_cases_ipv6_mapped_compatible_obfuscated_and_channels() {
    let blocked_ips = [
        "::ffff:127.0.0.1",
        "::ffff:7f00:1",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.1",
        "::ffff:172.16.0.1",
        "::ffff:192.168.1.1",
        "::ffff:0.0.0.0",
        "::127.0.0.1",
        "::169.254.169.254",
        "::10.0.0.1",
        "::1",
        "::",
        "fe80::1",
        "fc00::1",
        "fd12:3456:789a::1",
        "ff02::1",
        "100.64.0.1",
        "100.127.255.254",
        "224.0.0.1",
        "255.255.255.255",
    ];
    for ip_str in blocked_ips {
        let ip: IpAddr = ip_str.parse().expect("valid ip literal");
        assert!(is_forbidden_ip(ip), "Expected IP {ip_str} to be forbidden");
    }

    let blocked_urls = [
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:7f00:1]/",
        "http://[0:0:0:0:0:ffff:127.0.0.1]/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://[::127.0.0.1]/",
        "http://[::169.254.169.254]/",
        "http://2130706433/",
        "http://0x7f000001/",
        "http://0177.0.0.1/",
        "http://127.1/",
        "http://localhost./",
        "http://LOCALHOST/",
        "http://sub.localhost./",
        "http://metadata.google.internal./",
        "http://sub.metadata.google.internal/",
        "http://user@8.8.8.8/",
        "http://:pass@8.8.8.8/",
        "javascript:alert(1)",
        "gopher://127.0.0.1:6379/_INFO",
    ];

    for raw in blocked_urls {
        let res = validate_target_url(raw, false).await;
        assert!(
            res.is_err(),
            "Expected SSRF guard to block '{raw}', got: {res:?}"
        );
    }

    // Channel creation SSRF enforcement on webhook and discord
    let (_, app) = setup_mem_app(false, true).await;
    let (cookie, _) = register_user(&app, "ssrf-ch@example.com", "password123").await;

    for (ctype, cfg) in [
        ("webhook", json!({ "url": "http://127.0.0.1:8080/hook" })),
        (
            "webhook",
            json!({ "url": "http://169.254.169.254/latest/meta-data/" }),
        ),
        ("webhook", json!({ "url": "http://[::ffff:127.0.0.1]/hook" })),
        (
            "discord",
            json!({ "webhook_url": "http://127.0.0.1:8080/discord" }),
        ),
        (
            "discord",
            json!({ "webhook_url": "http://[::1]/discord" }),
        ),
    ] {
        let (status, _, body) = send_json_with_headers(
            &app,
            "POST",
            "/api/channels",
            &[("Cookie", &cookie)],
            Some(json!({
                "name": "Bad Hook",
                "channel_type": ctype,
                "config": cfg
            })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "Expected SSRF rejection on {ctype} channel, got {body}"
        );
    }
}

#[tokio::test]
async fn checker_redirect_limits_scheme_block_and_host_header_stripping() {
    let seen_host = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let seen_host_clone = seen_host.clone();

    let mock_router = Router::new()
        .route(
            "/check-host",
            get(move |headers: HeaderMap| {
                let store = seen_host_clone.clone();
                async move {
                    if let Some(h) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
                        store.lock().await.push(h.to_string());
                    }
                    (StatusCode::OK, "ok")
                }
            }),
        )
        .route("/redir-file", get(|| async { Redirect::temporary("file:///etc/passwd") }))
        .route("/redir-creds", get(|| async { Redirect::temporary("http://user:pass@127.0.0.1/") }))
        .route("/redir-loop", get(|| async { Redirect::temporary("/redir-loop") }))
        .route("/redir-rel", get(|| async { Redirect::temporary("/check-host") }));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_router).await;
    });

    let base_monitor = |url: String, headers_json: &str| MonitorRow {
        id: "m1".to_string(),
        user_id: "u1".to_string(),
        name: "Test".to_string(),
        monitor_type: "http".to_string(),
        url: Some(url),
        method: "GET".to_string(),
        headers_json: headers_json.to_string(),
        expected_status: 200,
        keyword: None,
        keyword_invert: 0,
        css_selector: None,
        last_content_hash: None,
        last_content_snippet: None,
        heartbeat_token: None,
        interval_secs: 60,
        timeout_ms: 5000,
        confirm_retries: 2,
        check_ssl: 0,
        ssl_warn_days: 14,
        ssl_days_remaining: None,
        ssl_expires_at: None,
        status: "pending".to_string(),
        consecutive_failures: 0,
        last_checked_at: None,
        last_latency_ms: None,
        next_check_at: None,
        created_at: "2026-01-01T00:00:00Z".to_string(),
        updated_at: "2026-01-01T00:00:00Z".to_string(),
    };

    // 1. Even if headers_json contains Host/HOST/host in DB, checker strips it
    let m_host = base_monitor(
        format!("http://{addr}/check-host"),
        r#"{"Host":"evil.internal","host":"evil2.internal","X-Safe":"1"}"#,
    );
    let outcome = run_monitor_check(&m_host, true).await;
    assert!(outcome.is_up, "expected up: {:?}", outcome.error_message);
    let recorded_hosts = seen_host.lock().await;
    assert_eq!(recorded_hosts.as_slice(), &[addr.to_string()]);
    drop(recorded_hosts);

    // 2. Redirect to disallowed scheme (file://) blocked
    let m_file = base_monitor(format!("http://{addr}/redir-file"), "{}");
    let out_file = run_monitor_check(&m_file, true).await;
    assert!(!out_file.is_up);
    assert!(
        out_file
            .error_message
            .as_deref()
            .unwrap_or("")
            .contains("Redirect blocked"),
        "got {:?}",
        out_file.error_message
    );

    // 3. Redirect to embedded credentials blocked
    let m_creds = base_monitor(format!("http://{addr}/redir-creds"), "{}");
    let out_creds = run_monitor_check(&m_creds, true).await;
    assert!(!out_creds.is_up);
    assert!(
        out_creds
            .error_message
            .as_deref()
            .unwrap_or("")
            .contains("Redirect blocked"),
        "got {:?}",
        out_creds.error_message
    );

    // 4. Infinite redirect loop capped at 5 hops
    let m_loop = base_monitor(format!("http://{addr}/redir-loop"), "{}");
    let out_loop = run_monitor_check(&m_loop, true).await;
    assert!(!out_loop.is_up);
    assert_eq!(
        out_loop.error_message.as_deref(),
        Some("Too many redirects (max 5)")
    );

    // 5. Relative Location redirect works
    let m_rel = base_monitor(format!("http://{addr}/redir-rel"), "{}");
    let out_rel = run_monitor_check(&m_rel, true).await;
    assert!(out_rel.is_up);

    handle.abort();
}

#[tokio::test]
async fn validation_boundaries_host_header_css_selector_slug_and_custom_accent() {
    let (_, app) = setup_mem_app(true, true).await;
    let (cookie, _) = register_user(&app, "val@example.com", "password123").await;

    // Create valid web_change monitor first
    let (status, _, created) = send_json_with_headers(
        &app,
        "POST",
        "/api/monitors",
        &[("Cookie", &cookie)],
        Some(json!({
            "name": "WC",
            "monitor_type": "web_change",
            "url": "https://1.1.1.1/",
            "css_selector": ".price",
            "interval_secs": 60
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let mon_id = created["monitor"]["id"].as_str().unwrap().to_string();

    // Host header injection on POST & PATCH (various casings/whitespace)
    for bad_key in ["Host", "host", "HOST", " host "] {
        let (st_post, _, _) = send_json_with_headers(
            &app,
            "POST",
            "/api/monitors",
            &[("Cookie", &cookie)],
            Some(json!({
                "name": "Bad",
                "monitor_type": "http",
                "url": "https://1.1.1.1/",
                "headers": { bad_key: "169.254.169.254" }
            })),
        )
        .await;
        assert_eq!(st_post, StatusCode::BAD_REQUEST, "POST failed for {bad_key}");

        let (st_patch, _, _) = send_json_with_headers(
            &app,
            "PATCH",
            &format!("/api/monitors/{mon_id}"),
            &[("Cookie", &cookie)],
            Some(json!({
                "headers": { bad_key: "169.254.169.254" }
            })),
        )
        .await;
        assert_eq!(st_patch, StatusCode::BAD_REQUEST, "PATCH failed for {bad_key}");
    }

    // Malformed css_selector on POST & PATCH
    for bad_sel in ["div[[invalid", ">>>", ":not(", "div >"] {
        let (st_post, _, _) = send_json_with_headers(
            &app,
            "POST",
            "/api/monitors",
            &[("Cookie", &cookie)],
            Some(json!({
                "name": "Bad CSS",
                "monitor_type": "web_change",
                "url": "https://1.1.1.1/",
                "css_selector": bad_sel
            })),
        )
        .await;
        assert_eq!(st_post, StatusCode::BAD_REQUEST, "POST CSS failed for {bad_sel}");

        let (st_patch, _, _) = send_json_with_headers(
            &app,
            "PATCH",
            &format!("/api/monitors/{mon_id}"),
            &[("Cookie", &cookie)],
            Some(json!({ "css_selector": bad_sel })),
        )
        .await;
        assert_eq!(st_patch, StatusCode::BAD_REQUEST, "PATCH CSS failed for {bad_sel}");
    }

    // Invalid slugs
    let long_slug = "a".repeat(65);
    for bad_slug in ["a", "-abc", "abc-", "ABC", "ab_cd", "ab cd", "../etc", &long_slug] {
        let (st, _, _) = send_json_with_headers(
            &app,
            "POST",
            "/api/status-pages",
            &[("Cookie", &cookie)],
            Some(json!({
                "slug": bad_slug,
                "title": "Test"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "slug '{bad_slug}' should be 400");
    }

    // Create valid status page for PATCH tests
    let (st, _, sp_created) = send_json_with_headers(
        &app,
        "POST",
        "/api/status-pages",
        &[("Cookie", &cookie)],
        Some(json!({
            "slug": "valid-slug-1",
            "title": "Valid",
            "custom_accent": "#AABBCC"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let sp_id = sp_created["status_page"]["id"].as_str().unwrap().to_string();

    // Invalid custom_accent on POST & PATCH
    for bad_accent in ["red", "#fff", "#12345", "#1234567", "#gggggg", "#f97316;x"] {
        let (st_post, _, _) = send_json_with_headers(
            &app,
            "POST",
            "/api/status-pages",
            &[("Cookie", &cookie)],
            Some(json!({
                "slug": "valid-slug-2",
                "title": "Bad Accent",
                "custom_accent": bad_accent
            })),
        )
        .await;
        assert_eq!(st_post, StatusCode::BAD_REQUEST, "POST accent '{bad_accent}'");

        let (st_patch, _, _) = send_json_with_headers(
            &app,
            "PATCH",
            &format!("/api/status-pages/{sp_id}"),
            &[("Cookie", &cookie)],
            Some(json!({ "custom_accent": bad_accent })),
        )
        .await;
        assert_eq!(st_patch, StatusCode::BAD_REQUEST, "PATCH accent '{bad_accent}'");
    }
}

#[tokio::test]
async fn auth_boundaries_expired_tampered_cookies_idor_and_rate_limiter() {
    // 1. ALLOW_REGISTRATION=false
    let (_, closed_app) = setup_mem_app(false, false).await;
    let (st_cfg, _, cfg_body) =
        send_json_with_headers(&closed_app, "GET", "/api/public/config", &[], None).await;
    assert_eq!(st_cfg, StatusCode::OK);
    assert_eq!(cfg_body["allow_registration"], false);

    let (st_reg, _, _) = send_json_with_headers(
        &closed_app,
        "POST",
        "/api/auth/register",
        &[],
        Some(json!({ "email": "closed@example.com", "password": "password123" })),
    )
    .await;
    assert_eq!(st_reg, StatusCode::FORBIDDEN);

    // 2. Tampered & expired session cookies
    let (state, app) = setup_mem_app(true, true).await;
    let (alice_cookie, alice_id) = register_user(&app, "alice-sec@example.com", "password123").await;
    let (bob_cookie, _) = register_user(&app, "bob-sec@example.com", "password123").await;

    let tampered_sig = format!("{alice_cookie}00");
    let wrong_hex = "pulserust_session=deadbeef.nothex";
    let missing_dot = "pulserust_session=nodothere";
    for bad_cookie in [&tampered_sig, wrong_hex, missing_dot] {
        let (st, _, _) = send_json_with_headers(
            &app,
            "GET",
            "/api/auth/me",
            &[("Cookie", bad_cookie)],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "cookie {bad_cookie} must 401");
    }

    // Expire Alice's session directly in DB
    let past = format_utc_rfc3339(Utc::now() - ChronoDuration::hours(1));
    sqlx::query("UPDATE sessions SET expires_at = ? WHERE user_id = ?")
        .bind(&past)
        .bind(&alice_id)
        .execute(&state.pool)
        .await
        .unwrap();

    let (st_exp, _, _) = send_json_with_headers(
        &app,
        "GET",
        "/api/auth/me",
        &[("Cookie", &alice_cookie)],
        None,
    )
    .await;
    assert_eq!(st_exp, StatusCode::UNAUTHORIZED, "expired session must 401");

    // Re-login Alice
    let (st_login, login_hdrs, _) = send_json_with_headers(
        &app,
        "POST",
        "/api/auth/login",
        &[],
        Some(json!({ "email": "alice-sec@example.com", "password": "password123" })),
    )
    .await;
    assert_eq!(st_login, StatusCode::OK);
    let alice_cookie = extract_cookie_pair(&login_hdrs);

    // 3. Cross-user IDOR checks on channel_ids, monitor_ids, check-now, private status page
    let (_, _, ch_alice) = send_json_with_headers(
        &app,
        "POST",
        "/api/channels",
        &[("Cookie", &alice_cookie)],
        Some(json!({
            "name": "Alice Hook",
            "channel_type": "webhook",
            "config": { "url": "http://127.0.0.1:9999/hook" }
        })),
    )
    .await;
    let alice_ch_id = ch_alice["channel"]["id"].as_str().unwrap().to_string();

    let (_, _, mon_alice) = send_json_with_headers(
        &app,
        "POST",
        "/api/monitors",
        &[("Cookie", &alice_cookie)],
        Some(json!({
            "name": "Alice Mon",
            "monitor_type": "http",
            "url": "http://127.0.0.1:9999/ok"
        })),
    )
    .await;
    let alice_mon_id = mon_alice["monitor"]["id"].as_str().unwrap().to_string();

    // Private status page returns 404 on public endpoint
    let (st_priv, _, _) = send_json_with_headers(
        &app,
        "POST",
        "/api/status-pages",
        &[("Cookie", &alice_cookie)],
        Some(json!({
            "slug": "alice-private",
            "title": "Private",
            "is_public": false,
            "monitor_ids": [&alice_mon_id]
        })),
    )
    .await;
    assert_eq!(st_priv, StatusCode::CREATED);

    let (st_pub_priv, _, _) = send_json_with_headers(
        &app,
        "GET",
        "/api/public/status/alice-private",
        &[],
        None,
    )
    .await;
    assert_eq!(st_pub_priv, StatusCode::NOT_FOUND);

    // Bob creates own monitor and status page
    let (_, _, mon_bob) = send_json_with_headers(
        &app,
        "POST",
        "/api/monitors",
        &[("Cookie", &bob_cookie)],
        Some(json!({
            "name": "Bob Mon",
            "monitor_type": "heartbeat"
        })),
    )
    .await;
    let bob_mon_id = mon_bob["monitor"]["id"].as_str().unwrap().to_string();

    let (_, _, sp_bob) = send_json_with_headers(
        &app,
        "POST",
        "/api/status-pages",
        &[("Cookie", &bob_cookie)],
        Some(json!({
            "slug": "bob-page",
            "title": "Bob"
        })),
    )
    .await;
    let bob_sp_id = sp_bob["status_page"]["id"].as_str().unwrap().to_string();

    // Bob IDOR attempts
    let (st1, _, _) = send_json_with_headers(
        &app,
        "PATCH",
        &format!("/api/monitors/{bob_mon_id}"),
        &[("Cookie", &bob_cookie)],
        Some(json!({ "channel_ids": [&alice_ch_id] })),
    )
    .await;
    assert_eq!(st1, StatusCode::NOT_FOUND);

    let (st2, _, _) = send_json_with_headers(
        &app,
        "POST",
        "/api/status-pages",
        &[("Cookie", &bob_cookie)],
        Some(json!({
            "slug": "bob-idor",
            "title": "IDOR",
            "monitor_ids": [&alice_mon_id]
        })),
    )
    .await;
    assert_eq!(st2, StatusCode::NOT_FOUND);

    let (st3, _, _) = send_json_with_headers(
        &app,
        "PATCH",
        &format!("/api/status-pages/{bob_sp_id}"),
        &[("Cookie", &bob_cookie)],
        Some(json!({ "monitor_ids": [&alice_mon_id] })),
    )
    .await;
    assert_eq!(st3, StatusCode::NOT_FOUND);

    let (st4, _, _) = send_json_with_headers(
        &app,
        "POST",
        &format!("/api/monitors/{alice_mon_id}/check-now"),
        &[("Cookie", &bob_cookie)],
        None,
    )
    .await;
    assert_eq!(st4, StatusCode::NOT_FOUND);

    // 4. Rate limiter 429 after 20 requests from same IP, while another IP works
    for i in 0..20 {
        let (st, _, _) = send_json_with_headers(
            &app,
            "POST",
            "/api/auth/login",
            &[("X-Forwarded-For", "198.51.100.10")],
            Some(json!({ "email": "nobody@example.com", "password": "wrongpassword" })),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "attempt {i} should be 401");
    }

    let (st_429, _, _) = send_json_with_headers(
        &app,
        "POST",
        "/api/auth/login",
        &[("X-Forwarded-For", "198.51.100.10")],
        Some(json!({ "email": "nobody@example.com", "password": "wrongpassword" })),
    )
    .await;
    assert_eq!(st_429, StatusCode::TOO_MANY_REQUESTS);

    let (st_other_ip, _, _) = send_json_with_headers(
        &app,
        "POST",
        "/api/auth/login",
        &[("X-Forwarded-For", "198.51.100.11")],
        Some(json!({ "email": "nobody@example.com", "password": "wrongpassword" })),
    )
    .await;
    assert_eq!(st_other_ip, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn concurrency_check_now_unique_incident_maintenance_idempotency_and_wal_mode() {
    // 1. Verify file-backed SQLite WAL mode & foreign_keys
    let temp_db_path = std::env::temp_dir().join(format!("pulserust_probe_{}.db", Uuid::new_v4()));
    let db_url = format!("sqlite://{}?mode=rwc", temp_db_path.display());

    let cfg = make_test_config(&db_url, true, true);
    let state = init_app_state(cfg).await.expect("init file-backed state");
    let app = build_router(state.clone());

    let journal_mode: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(journal_mode.to_ascii_lowercase(), "wal");

    let fk_enabled: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(fk_enabled, 1);

    // 2. Concurrent check-now stress test against mutable mock server (down -> up)
    let return_status = Arc::new(AtomicUsize::new(502));
    let return_status_clone = return_status.clone();
    let mock_router = Router::new().route(
        "/target",
        get(move || {
            let code = return_status_clone.load(Ordering::SeqCst);
            async move {
                if code == 200 {
                    (StatusCode::OK, "healthy")
                } else {
                    (StatusCode::BAD_GATEWAY, "bad gateway")
                }
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_router).await;
    });

    let (cookie, _) = register_user(&app, "conc@example.com", "password123").await;
    let (st_mon, _, mon_body) = send_json_with_headers(
        &app,
        "POST",
        "/api/monitors",
        &[("Cookie", &cookie)],
        Some(json!({
            "name": "Concurrent Target",
            "monitor_type": "http",
            "url": format!("http://{mock_addr}/target"),
            "confirm_retries": 2,
            "interval_secs": 60,
            "check_ssl": false
        })),
    )
    .await;
    assert_eq!(st_mon, StatusCode::CREATED);
    let mon_id = mon_body["monitor"]["id"].as_str().unwrap().to_string();

    // Fire 20 concurrent check-now calls while target returns 502
    let mut handles = Vec::new();
    for _ in 0..20 {
        let app_c = app.clone();
        let cookie_c = cookie.clone();
        let mon_c = mon_id.clone();
        handles.push(tokio::spawn(async move {
            send_json_with_headers(
                &app_c,
                "POST",
                &format!("/api/monitors/{mon_c}/check-now"),
                &[("Cookie", &cookie_c)],
                None,
            )
            .await
        }));
    }
    for h in handles {
        let (st, _, body) = h.await.unwrap();
        assert_eq!(st, StatusCode::OK, "concurrent check-now failed: {body}");
    }

    let open_incidents: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM incidents WHERE monitor_id = ? AND kind = 'downtime' AND resolved_at IS NULL",
    )
    .bind(&mon_id)
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert_eq!(open_incidents, 1, "idx_open_incident must enforce 1 open incident");

    let total_checks: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM check_results WHERE monitor_id = ?",
    )
    .bind(&mon_id)
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert_eq!(total_checks, 20);

    // Recover target -> 200 OK and fire 20 concurrent check-now calls
    return_status.store(200, Ordering::SeqCst);
    let mut recover_handles = Vec::new();
    for _ in 0..20 {
        let app_c = app.clone();
        let cookie_c = cookie.clone();
        let mon_c = mon_id.clone();
        recover_handles.push(tokio::spawn(async move {
            send_json_with_headers(
                &app_c,
                "POST",
                &format!("/api/monitors/{mon_c}/check-now"),
                &[("Cookie", &cookie_c)],
                None,
            )
            .await
        }));
    }
    for h in recover_handles {
        let (st, _, _) = h.await.unwrap();
        assert_eq!(st, StatusCode::OK);
    }

    let open_after: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM incidents WHERE monitor_id = ? AND resolved_at IS NULL",
    )
    .bind(&mon_id)
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert_eq!(open_after, 0);

    // 3. hourly_rollups idempotency + retention pruning + daily merge
    let old_ts = format_utc_rfc3339(Utc::now() - ChronoDuration::days(10));
    let old_hour = format_hour_bucket(Utc::now() - ChronoDuration::days(10));
    sqlx::query(
        "INSERT INTO check_results (monitor_id, status_code, is_up, latency_ms, checked_at) VALUES (?, 200, 1, 50, ?)",
    )
    .bind(&mon_id)
    .bind(&old_ts)
    .execute(&state.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO hourly_rollups (monitor_id, hour_bucket, total_checks, up_checks, avg_latency_ms, min_latency_ms, max_latency_ms) VALUES (?, ?, 1, 1, 50.0, 50, 50)",
    )
    .bind(&mon_id)
    .bind(&old_hour)
    .execute(&state.pool)
    .await
    .unwrap();

    // Run maintenance 3 times in a row
    for _ in 0..3 {
        run_maintenance_once(&state.pool, 7).await.unwrap();
    }

    // Old raw check_result is pruned, but old rollup remains; today's rollup has exact 40 checks
    let old_raw_left: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM check_results WHERE monitor_id = ? AND checked_at = ?",
    )
    .bind(&mon_id)
    .bind(&old_ts)
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert_eq!(old_raw_left, 0);

    let today_hour = format_hour_bucket(Utc::now());
    let today_rollup_total: i64 = sqlx::query_scalar(
        "SELECT total_checks FROM hourly_rollups WHERE monitor_id = ? AND hour_bucket = ?",
    )
    .bind(&mon_id)
    .bind(&today_hour)
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert_eq!(
        today_rollup_total, 40,
        "hourly_rollups must be idempotent across repeated runs"
    );

    // compute_daily_bars_and_uptime must not double-count rolled-up + live checks
    let (bars, _) = compute_daily_bars_and_uptime(&state.pool, &mon_id)
        .await
        .unwrap();
    let today_str = Utc::now().date_naive().format("%Y-%m-%d").to_string();
    let today_bar = bars.iter().find(|b| b.date == today_str).unwrap();
    assert_eq!(today_bar.total_checks, 40);

    server_handle.abort();
    drop(app);
    drop(state);

    for suffix in ["", "-wal", "-shm"] {
        let p = format!("{}{}", temp_db_path.display(), suffix);
        let _ = std::fs::remove_file(p);
    }
}

#[tokio::test]
async fn interval_secs_extreme_value_does_not_panic() {
    let (_, app) = setup_mem_app(true, true).await;
    let (cookie, _) = register_user(&app, "extreme@example.com", "password123").await;

    let (status, _, body) = send_json_with_headers(
        &app,
        "POST",
        "/api/monitors",
        &[("Cookie", &cookie)],
        Some(json!({
            "name": "Extreme Interval",
            "monitor_type": "heartbeat",
            "interval_secs": 9_999_999_999_999_999i64
        })),
    )
    .await;
    // Either 400 Bad Request or 201 Created is acceptable; panicking/500 is NOT
    assert!(
        status == StatusCode::BAD_REQUEST || status == StatusCode::CREATED,
        "unexpected status {status}: {body}"
    );
}

#[tokio::test]
async fn security_hardening_headers_csrf_redaction_telegram_validation_and_body_cap() {
    let (_, app) = setup_mem_app(true, true).await;

    // 1. Security response headers on HTML and private API routes
    let resp_root = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp_root.status(), StatusCode::OK);
    let h = resp_root.headers();
    assert_eq!(h.get("x-frame-options").unwrap(), "DENY");
    assert_eq!(h.get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(
        h.get("referrer-policy").unwrap(),
        "strict-origin-when-cross-origin"
    );
    assert!(h
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("frame-ancestors 'none'"));

    let (cookie, _) = register_user(&app, "sec@example.com", "password123").await;
    let (_, me_headers, _) = send_json_with_headers(
        &app,
        "GET",
        "/api/auth/me",
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(me_headers.get("cache-control").unwrap(), "no-store");

    // 2. CSRF checks on cookie-authenticated mutations (Bearer exempted)
    let (st_evil_origin, _, _) = send_json_with_headers(
        &app,
        "POST",
        "/api/monitors",
        &[
            ("Cookie", &cookie),
            ("Origin", "https://evil.example"),
        ],
        Some(json!({ "name": "Evil", "monitor_type": "heartbeat", "interval_secs": 60 })),
    )
    .await;
    assert_eq!(st_evil_origin, StatusCode::FORBIDDEN);

    let (st_cross_site, _, _) = send_json_with_headers(
        &app,
        "POST",
        "/api/monitors",
        &[
            ("Cookie", &cookie),
            ("Sec-Fetch-Site", "cross-site"),
        ],
        Some(json!({ "name": "Evil2", "monitor_type": "heartbeat", "interval_secs": 60 })),
    )
    .await;
    assert_eq!(st_cross_site, StatusCode::FORBIDDEN);

    let (st_good_origin, _, _) = send_json_with_headers(
        &app,
        "POST",
        "/api/monitors",
        &[
            ("Cookie", &cookie),
            ("Origin", "http://localhost:8080"),
        ],
        Some(json!({ "name": "Good", "monitor_type": "heartbeat", "interval_secs": 60 })),
    )
    .await;
    assert_eq!(st_good_origin, StatusCode::CREATED);

    let (st_key, _, key_body) = send_json_with_headers(
        &app,
        "POST",
        "/api/auth/api-key",
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(st_key, StatusCode::OK);
    let bearer = format!("Bearer {}", key_body["api_key"].as_str().unwrap());

    let (st_bearer, _, _) = send_json_with_headers(
        &app,
        "POST",
        "/api/monitors",
        &[
            ("Authorization", &bearer),
            ("Origin", "https://evil.example"),
        ],
        Some(json!({ "name": "CLI OK", "monitor_type": "heartbeat", "interval_secs": 60 })),
    )
    .await;
    assert_eq!(st_bearer, StatusCode::CREATED);

    // 3. Telegram bot_token injection rejected & channel secret redaction
    for bad_tok in ["123/../../evil", "123@evil.com/x", "badtoken"] {
        let (st, _, _) = send_json_with_headers(
            &app,
            "POST",
            "/api/channels",
            &[("Cookie", &cookie)],
            Some(json!({
                "name": "Bad TG",
                "channel_type": "telegram",
                "config": { "bot_token": bad_tok, "chat_id": "123456" }
            })),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "token '{bad_tok}' should fail");
    }

    let valid_tg_token = "123456789:AAH1234567890_abcdefghijklmnopqrstuv";
    let (st_tg, _, tg_body) = send_json_with_headers(
        &app,
        "POST",
        "/api/channels",
        &[("Cookie", &cookie)],
        Some(json!({
            "name": "Valid TG",
            "channel_type": "telegram",
            "config": { "bot_token": valid_tg_token, "chat_id": "-1001234567890" }
        })),
    )
    .await;
    assert_eq!(st_tg, StatusCode::CREATED, "valid TG failed: {tg_body}");
    assert_ne!(tg_body["channel"]["config"]["bot_token"], valid_tg_token);
    assert_eq!(tg_body["channel"]["config"]["has_bot_token"], true);
    assert_eq!(tg_body["channel"]["config"]["chat_id"], "-1001234567890");

    let (st_wh, _, wh_body) = send_json_with_headers(
        &app,
        "POST",
        "/api/channels",
        &[("Cookie", &cookie)],
        Some(json!({
            "name": "Signed Hook",
            "channel_type": "webhook",
            "config": { "url": "https://example.com/hook", "secret": "super_secret_value_123" }
        })),
    )
    .await;
    assert_eq!(st_wh, StatusCode::CREATED);
    assert_ne!(
        wh_body["channel"]["config"]["secret"],
        "super_secret_value_123"
    );
    assert_eq!(wh_body["channel"]["config"]["has_secret"], true);

    let (st_list, _, list_body) = send_json_with_headers(
        &app,
        "GET",
        "/api/channels",
        &[("Cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(st_list, StatusCode::OK);
    let serialized = list_body.to_string();
    assert!(!serialized.contains(valid_tg_token));
    assert!(!serialized.contains("super_secret_value_123"));

    // 4. Bounded response body read (3 MB payload capped at 2 MB)
    let big_router = Router::new()
        .route(
            "/head-keyword",
            get(|| async {
                let mut s = String::from("START_OK ");
                s.push_str(&"x".repeat(3 * 1024 * 1024));
                s
            }),
        )
        .route(
            "/tail-keyword",
            get(|| async {
                let mut s = "x".repeat(2_500_000);
                s.push_str(" TAIL_BEYOND_CAP");
                s
            }),
        );
    let big_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let big_addr = big_listener.local_addr().unwrap();
    let big_handle = tokio::spawn(async move {
        let _ = axum::serve(big_listener, big_router).await;
    });

    let base_monitor = |url: String, headers_json: &str| MonitorRow {
        id: "m1".to_string(),
        user_id: "u1".to_string(),
        name: "Test".to_string(),
        monitor_type: "http".to_string(),
        url: Some(url),
        method: "GET".to_string(),
        headers_json: headers_json.to_string(),
        expected_status: 200,
        keyword: None,
        keyword_invert: 0,
        css_selector: None,
        last_content_hash: None,
        last_content_snippet: None,
        heartbeat_token: None,
        interval_secs: 60,
        timeout_ms: 5000,
        confirm_retries: 2,
        check_ssl: 0,
        ssl_warn_days: 14,
        ssl_days_remaining: None,
        ssl_expires_at: None,
        status: "pending".to_string(),
        consecutive_failures: 0,
        last_checked_at: None,
        last_latency_ms: None,
        next_check_at: None,
        created_at: "2026-01-01T00:00:00Z".to_string(),
        updated_at: "2026-01-01T00:00:00Z".to_string(),
    };

    let mut mon_head = base_monitor(format!("http://{big_addr}/head-keyword"), "{}");
    mon_head.keyword = Some("START_OK".to_string());
    let out_head = run_monitor_check(&mon_head, true).await;
    assert!(out_head.is_up, "expected START_OK before 2MB cap: {:?}", out_head.error_message);

    let mut mon_tail = base_monitor(format!("http://{big_addr}/tail-keyword"), "{}");
    mon_tail.keyword = Some("TAIL_BEYOND_CAP".to_string());
    let out_tail = run_monitor_check(&mon_tail, true).await;
    assert!(!out_tail.is_up, "keyword past 2MB cap must not be read");
    big_handle.abort();

    // 5. Cross-origin redirect strips Authorization and Cookie headers
    let hop2_headers = Arc::new(tokio::sync::Mutex::new(Vec::<(Option<String>, Option<String>)>::new()));
    let hop2_capture = hop2_headers.clone();
    let hop2_router = Router::new().route(
        "/target",
        get(move |headers: HeaderMap| {
            let cap = hop2_capture.clone();
            async move {
                let auth = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let ck = headers
                    .get(header::COOKIE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                cap.lock().await.push((auth, ck));
                "landed"
            }
        }),
    );
    let hop2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hop2_addr = hop2_listener.local_addr().unwrap();
    let hop2_handle = tokio::spawn(async move {
        let _ = axum::serve(hop2_listener, hop2_router).await;
    });

    let hop1_url_target = format!("http://{hop2_addr}/target");
    let hop1_router = Router::new().route(
        "/jump",
        get(move || {
            let u = hop1_url_target.clone();
            async move { Redirect::temporary(&u) }
        }),
    );
    let hop1_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hop1_addr = hop1_listener.local_addr().unwrap();
    let hop1_handle = tokio::spawn(async move {
        let _ = axum::serve(hop1_listener, hop1_router).await;
    });

    let mon_redir = base_monitor(
        format!("http://{hop1_addr}/jump"),
        r#"{"Authorization":"Bearer secret","Cookie":"sid=abc","X-Custom":"keep"}"#,
    );
    let redir_out = run_monitor_check(&mon_redir, true).await;
    assert!(redir_out.is_up, "redirect failed: {:?}", redir_out.error_message);
    let captured = hop2_headers.lock().await;
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].0, None, "Authorization must be stripped on cross-origin redirect");
    assert_eq!(captured[0].1, None, "Cookie must be stripped on cross-origin redirect");
    hop1_handle.abort();
    hop2_handle.abort();

    // 6. Oversized password rejected with 400
    let too_long_pw = "a".repeat(129);
    let (st_long, _, _) = send_json_with_headers(
        &app,
        "POST",
        "/api/auth/register",
        &[],
        Some(json!({ "email": "longpw@example.com", "password": too_long_pw })),
    )
    .await;
    assert_eq!(st_long, StatusCode::BAD_REQUEST);

    // 7. CF-Connecting-IP precedence & rightmost X-Forwarded-For anti-spoofing
    let mut hdrs = HeaderMap::new();
    hdrs.insert("x-forwarded-for", "1.1.1.1, 203.0.113.9".parse().unwrap());
    assert_eq!(
        pulserust::security::extract_client_ip(&hdrs, None),
        "203.0.113.9"
    );
    hdrs.insert("cf-connecting-ip", "198.51.100.77".parse().unwrap());
    assert_eq!(
        pulserust::security::extract_client_ip(&hdrs, None),
        "198.51.100.77"
    );
}
