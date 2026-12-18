use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::extract::State as AxumState;
use axum::http::{header, HeaderMap, Request, Response, StatusCode};
use axum::routing::{get, post};
use axum::Router;
use chrono::{Duration as ChronoDuration, SecondsFormat, Utc};
use pulserust::config::{Config, DEFAULT_DEV_SECRET};
use pulserust::security::verify_hmac_sha256_hex;
use pulserust::{build_router, init_app_state};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tower::ServiceExt;

fn make_test_config(allow_private_targets: bool, allow_registration: bool, app_name: &str) -> Config {
    Config {
        port: 0,
        database_url: "sqlite://:memory:".to_string(),
        app_name: app_name.to_string(),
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

async fn setup_app(
    allow_private_targets: bool,
    allow_registration: bool,
    app_name: &str,
) -> Router {
    let cfg = make_test_config(allow_private_targets, allow_registration, app_name);
    let state = init_app_state(cfg).await.expect("init test app state");
    build_router(state)
}

async fn send_req(app: &Router, req: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let resp: Response<Body> = app.clone().oneshot(req).await.expect("oneshot request");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .expect("read response body")
        .to_vec();
    (status, headers, bytes)
}

async fn send_json(
    app: &Router,
    method: &str,
    uri: &str,
    cookie_or_bearer: Option<(&str, &str)>,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some((hdr_name, hdr_val)) = cookie_or_bearer {
        builder = builder.header(hdr_name, hdr_val);
    }
    let req = match body {
        Some(val) => builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(val.to_string()))
            .expect("build json request"),
        None => builder.body(Body::empty()).expect("build empty request"),
    };
    let (status, headers, bytes) = send_req(app, req).await;
    let json_val: Value =
        serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes).to_string() }));
    (status, headers, json_val)
}

fn extract_set_cookie_pair(headers: &HeaderMap) -> Option<(String, String)> {
    for val in headers.get_all(header::SET_COOKIE) {
        let s = val.to_str().ok()?;
        let cookie_pair = s.split(';').next()?.trim().to_string();
        return Some((cookie_pair, s.to_string()));
    }
    None
}

async fn register_user(app: &Router, email: &str, password: &str) -> (String, Value) {
    let (status, headers, body) = send_json(
        app,
        "POST",
        "/api/auth/register",
        None,
        Some(json!({ "email": email, "password": password })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "register failed: {body}");
    let (cookie_pair, _) = extract_set_cookie_pair(&headers).expect("Set-Cookie header on register");
    (cookie_pair, body)
}

#[tokio::test]
async fn health_public_config_and_html_branding_work_for_default_and_custom_app_name() {
    let app = setup_app(false, true, "PulseRust").await;

    let (status, _, health) = send_json(&app, "GET", "/health", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(health["status"], "ok");
    assert_eq!(health["db"], "ok");
    assert_eq!(health["app_name"], "PulseRust");
    assert_eq!(health["active_monitors"], 0);

    let (status, _, cfg) = send_json(&app, "GET", "/api/public/config", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cfg["app_name"], "PulseRust");
    assert_eq!(cfg["allow_registration"], true);

    let (status, headers, html_bytes) = send_req(
        &app,
        Request::builder().uri("/").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers
        .get(header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("text/html"));
    let html = String::from_utf8(html_bytes).unwrap();
    assert!(html.contains("PulseRust"));
    assert!(!html.contains("{{APP_NAME}}"));

    let (status, _, status_html_bytes) = send_req(
        &app,
        Request::builder()
            .uri("/status/test-slug")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let status_html = String::from_utf8(status_html_bytes).unwrap();
    assert!(status_html.contains("PulseRust"));
    assert!(!status_html.contains("{{APP_NAME}}"));

    // Custom APP_NAME branding
    let custom_app = setup_app(false, false, "AcmePulse").await;
    let (status, _, custom_health) = send_json(&custom_app, "GET", "/health", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(custom_health["app_name"], "AcmePulse");

    let (status, _, custom_index) = send_req(
        &custom_app,
        Request::builder().uri("/").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(String::from_utf8(custom_index)
        .unwrap()
        .contains("AcmePulse"));

    let (status, _, custom_status_page) = send_req(
        &custom_app,
        Request::builder()
            .uri("/status/test-slug")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(String::from_utf8(custom_status_page)
        .unwrap()
        .contains("AcmePulse"));
}

#[tokio::test]
async fn auth_registration_gate_cookie_api_key_logout_and_login_flow() {
    // 1. ALLOW_REGISTRATION=false rejects /api/auth/register with 403
    let closed_app = setup_app(false, false, "PulseRust").await;
    let (status, _, body) = send_json(
        &closed_app,
        "POST",
        "/api/auth/register",
        None,
        Some(json!({ "email": "alice@example.com", "password": "password123" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "expected 403, got {body}");

    // 2. ALLOW_REGISTRATION=true full auth lifecycle
    let app = setup_app(false, true, "PulseRust").await;
    let (status, headers, reg_body) = send_json(
        &app,
        "POST",
        "/api/auth/register",
        None,
        Some(json!({ "email": "alice@example.com", "password": "password123" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(reg_body["user"]["email"], "alice@example.com");
    assert_eq!(reg_body["quotas"]["max_monitors"], 5);
    assert_eq!(reg_body["quotas"]["min_interval_secs"], 60);

    let (cookie_pair, full_cookie_hdr) =
        extract_set_cookie_pair(&headers).expect("session Set-Cookie");
    assert!(cookie_pair.starts_with("pulserust_session="));
    assert!(full_cookie_hdr.contains("Path=/; HttpOnly; SameSite=Lax"));

    // Cookie authenticates /api/auth/me
    let (status, _, me_body) =
        send_json(&app, "GET", "/api/auth/me", Some(("Cookie", &cookie_pair)), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me_body["user"]["email"], "alice@example.com");

    // Issue API key and authenticate with Bearer pr_...
    let (status, _, key_body) = send_json(
        &app,
        "POST",
        "/api/auth/api-key",
        Some(("Cookie", &cookie_pair)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let api_key = key_body["api_key"].as_str().expect("api_key string");
    assert!(api_key.starts_with("pr_"));
    let bearer = format!("Bearer {api_key}");

    let (status, _, me_bearer) = send_json(
        &app,
        "GET",
        "/api/auth/me",
        Some(("Authorization", &bearer)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me_bearer["user"]["email"], "alice@example.com");

    // Logout clears cookie and invalidates session
    let (status, logout_headers, _) = send_json(
        &app,
        "POST",
        "/api/auth/logout",
        Some(("Cookie", &cookie_pair)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, cleared_hdr) =
        extract_set_cookie_pair(&logout_headers).expect("cleared Set-Cookie");
    assert!(cleared_hdr.contains("pulserust_session=;"));
    assert!(cleared_hdr.contains("Max-Age=0"));

    let (status, _, _) =
        send_json(&app, "GET", "/api/auth/me", Some(("Cookie", &cookie_pair)), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Login issues new working session cookie
    let (status, login_headers, _) = send_json(
        &app,
        "POST",
        "/api/auth/login",
        None,
        Some(json!({ "email": "alice@example.com", "password": "password123" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (new_cookie, _) = extract_set_cookie_pair(&login_headers).expect("login Set-Cookie");
    let (status, _, me_after_login) =
        send_json(&app, "GET", "/api/auth/me", Some(("Cookie", &new_cookie)), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me_after_login["user"]["email"], "alice@example.com");
}

#[tokio::test]
async fn quotas_and_ssrf_validation_on_monitor_creation() {
    let app = setup_app(false, true, "PulseRust").await;
    let (cookie, _) = register_user(&app, "quota@example.com", "password123").await;

    // SSRF validation blocks metadata & loopback when allow_private_targets == false
    for bad_url in ["http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:8080/"] {
        let (status, _, body) = send_json(
            &app,
            "POST",
            "/api/monitors",
            Some(("Cookie", &cookie)),
            Some(json!({
                "name": "Bad Target",
                "monitor_type": "http",
                "url": bad_url,
                "interval_secs": 60
            })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "expected SSRF rejection for {bad_url}, got {body}"
        );
    }

    // Free tier rejects interval_secs < 60
    let (status, _, _) = send_json(
        &app,
        "POST",
        "/api/monitors",
        Some(("Cookie", &cookie)),
        Some(json!({
            "name": "Too Fast",
            "monitor_type": "http",
            "url": "https://1.1.1.1/",
            "interval_secs": 30
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Host header override rejected
    let (status, _, _) = send_json(
        &app,
        "POST",
        "/api/monitors",
        Some(("Cookie", &cookie)),
        Some(json!({
            "name": "Host Spoof",
            "monitor_type": "http",
            "url": "https://1.1.1.1/",
            "headers": { "Host": "internal.service" },
            "interval_secs": 60
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Free tier allows 5 monitors and rejects the 6th with 403
    for i in 1..=5 {
        let (status, _, body) = send_json(
            &app,
            "POST",
            "/api/monitors",
            Some(("Cookie", &cookie)),
            Some(json!({
                "name": format!("Monitor {i}"),
                "monitor_type": "heartbeat",
                "interval_secs": 60
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "monitor {i} failed: {body}");
    }

    let (status, _, _) = send_json(
        &app,
        "POST",
        "/api/monitors",
        Some(("Cookie", &cookie)),
        Some(json!({
            "name": "Monitor 6",
            "monitor_type": "heartbeat",
            "interval_secs": 60
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn http_web_change_and_public_status_page_end_to_end() {
    // Local mock HTTP server serving both /healthz and mutable /pricing HTML
    let page_html = Arc::new(Mutex::new(
        r#"<html><body><div class="price">  $19.99 </div></body></html>"#.to_string(),
    ));
    let html_state = page_html.clone();

    let mock_router = Router::new()
        .route("/healthz", get(|| async { (StatusCode::OK, "SERVICE_OK_KEYWORD") }))
        .route(
            "/pricing",
            get({
                let st = html_state.clone();
                move || {
                    let st = st.clone();
                    async move {
                        let body = st.lock().await.clone();
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "text/html")],
                            body,
                        )
                    }
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_router).await;
    });

    let app = setup_app(true, true, "PulseRust").await;
    let (cookie, _) = register_user(&app, "ops@example.com", "password123").await;

    // 1. HTTP monitor + check-now + daily_uptime verification
    let http_url = format!("http://{mock_addr}/healthz");
    let (status, _, create_http) = send_json(
        &app,
        "POST",
        "/api/monitors",
        Some(("Cookie", &cookie)),
        Some(json!({
            "name": "API Health",
            "monitor_type": "http",
            "url": http_url,
            "expected_status": 200,
            "keyword": "SERVICE_OK_KEYWORD",
            "interval_secs": 60,
            "check_ssl": false
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let http_mon_id = create_http["monitor"]["id"].as_str().unwrap().to_string();

    let (status, _, check_res) = send_json(
        &app,
        "POST",
        &format!("/api/monitors/{http_mon_id}/check-now"),
        Some(("Cookie", &cookie)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "check-now failed: {check_res}");
    assert_eq!(check_res["monitor"]["status"], "up");
    assert_eq!(check_res["check"]["is_up"], true);
    assert_eq!(check_res["check"]["status_code"], 200);

    let (status, _, detail) = send_json(
        &app,
        "GET",
        &format!("/api/monitors/{http_mon_id}"),
        Some(("Cookie", &cookie)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let today_str = Utc::now().date_naive().format("%Y-%m-%d").to_string();
    let daily_bars = detail["daily_uptime"].as_array().unwrap();
    assert_eq!(daily_bars.len(), 90);
    let today_bar = daily_bars
        .iter()
        .find(|b| b["date"] == today_str)
        .expect("today's daily bar");
    assert!(today_bar["total_checks"].as_i64().unwrap() >= 1);
    assert_eq!(today_bar["status"], "up");

    // 2. Web-Change monitor: baseline capture then diff detection
    let pricing_url = format!("http://{mock_addr}/pricing");
    let (status, _, create_wc) = send_json(
        &app,
        "POST",
        "/api/monitors",
        Some(("Cookie", &cookie)),
        Some(json!({
            "name": "Pricing Watch",
            "monitor_type": "web_change",
            "url": pricing_url,
            "css_selector": ".price",
            "interval_secs": 60,
            "check_ssl": false
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let wc_id = create_wc["monitor"]["id"].as_str().unwrap().to_string();

    // Baseline check
    let (status, _, wc_check1) = send_json(
        &app,
        "POST",
        &format!("/api/monitors/{wc_id}/check-now"),
        Some(("Cookie", &cookie)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(wc_check1["monitor"]["last_content_snippet"], "$19.99");
    assert!(wc_check1["monitor"]["last_content_hash"].as_str().is_some());

    let (_, _, wc_detail1) = send_json(
        &app,
        "GET",
        &format!("/api/monitors/{wc_id}"),
        Some(("Cookie", &cookie)),
        None,
    )
    .await;
    assert_eq!(wc_detail1["incidents"].as_array().unwrap().len(), 0);

    // Mutate mock HTML and re-check
    *page_html.lock().await =
        r#"<html><body><div class="price">  $24.99 </div></body></html>"#.to_string();

    let (status, _, wc_check2) = send_json(
        &app,
        "POST",
        &format!("/api/monitors/{wc_id}/check-now"),
        Some(("Cookie", &cookie)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(wc_check2["monitor"]["last_content_snippet"], "$24.99");

    let (_, _, wc_detail2) = send_json(
        &app,
        "GET",
        &format!("/api/monitors/{wc_id}"),
        Some(("Cookie", &cookie)),
        None,
    )
    .await;
    let wc_incidents = wc_detail2["incidents"].as_array().unwrap();
    assert_eq!(wc_incidents.len(), 1);
    assert_eq!(wc_incidents[0]["kind"], "content_change");
    assert_eq!(wc_incidents[0]["diff_before"], "$19.99");
    assert_eq!(wc_incidents[0]["diff_after"], "$24.99");

    // 3. Public Status Page flow
    let (status, _, sp_create) = send_json(
        &app,
        "POST",
        "/api/status-pages",
        Some(("Cookie", &cookie)),
        Some(json!({
            "slug": "acme-status",
            "title": "Acme Status",
            "description": "Live service health",
            "custom_accent": "#22c55e",
            "is_public": true,
            "monitor_ids": [http_mon_id]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "status page create: {sp_create}");

    let (status, _, public_status) = send_json(
        &app,
        "GET",
        "/api/public/status/acme-status",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(public_status["app_name"], "PulseRust");
    assert_eq!(public_status["overall_status"], "operational");
    assert_eq!(public_status["status_page"]["slug"], "acme-status");
    let pub_monitors = public_status["monitors"].as_array().unwrap();
    assert_eq!(pub_monitors.len(), 1);
    let pub_today = pub_monitors[0]["daily_bars"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["date"] == today_str)
        .expect("public today bar");
    assert!(pub_today["total_checks"].as_i64().unwrap() >= 1);

    server_handle.abort();
}

#[derive(Clone)]
struct CapturedWebhook {
    headers: HeaderMap,
    body: Vec<u8>,
}

#[tokio::test]
async fn heartbeat_toggle_webhook_hmac_signature_and_multi_user_isolation() {
    let captured: Arc<Mutex<Vec<CapturedWebhook>>> = Arc::new(Mutex::new(Vec::new()));
    let webhook_router = Router::new().route(
        "/hook",
        post(
            |AxumState(store): AxumState<Arc<Mutex<Vec<CapturedWebhook>>>>,
             headers: HeaderMap,
             body: axum::body::Bytes| async move {
                store.lock().await.push(CapturedWebhook {
                    headers,
                    body: body.to_vec(),
                });
                StatusCode::OK
            },
        ),
    ).with_state(captured.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hook_addr = listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, webhook_router).await;
    });

    let app = setup_app(true, true, "PulseRust").await;
    let (alice_cookie, _) = register_user(&app, "alice@example.com", "password123").await;
    let (bob_cookie, _) = register_user(&app, "bob@example.com", "password123").await;

    // 1. Heartbeat creation, ping, and pause/resume toggle
    let (status, _, hb_create) = send_json(
        &app,
        "POST",
        "/api/monitors",
        Some(("Cookie", &alice_cookie)),
        Some(json!({
            "name": "Nightly Backup",
            "monitor_type": "heartbeat",
            "interval_secs": 60
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let hb_id = hb_create["monitor"]["id"].as_str().unwrap().to_string();
    let hb_token = hb_create["monitor"]["heartbeat_token"]
        .as_str()
        .unwrap()
        .to_string();

    let (status, _, ping_resp) = send_json(
        &app,
        "POST",
        &format!("/api/heartbeat/{hb_token}"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ping_resp["status"], "up");

    // Toggle -> paused
    let (status, _, toggle1) = send_json(
        &app,
        "POST",
        &format!("/api/monitors/{hb_id}/toggle"),
        Some(("Cookie", &alice_cookie)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(toggle1["monitor"]["status"], "paused");

    let (status, _, ping_paused) = send_json(
        &app,
        "POST",
        &format!("/api/heartbeat/{hb_token}"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ping_paused["status"], "paused");

    // Toggle -> resumed (pending)
    let (status, _, toggle2) = send_json(
        &app,
        "POST",
        &format!("/api/monitors/{hb_id}/toggle"),
        Some(("Cookie", &alice_cookie)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(toggle2["monitor"]["status"], "pending");

    // 2. Webhook channel with secret + HMAC signature verification
    let hook_secret = "whsec_pulserust_test_secret";
    let hook_url = format!("http://{hook_addr}/hook");
    let (status, _, ch_create) = send_json(
        &app,
        "POST",
        "/api/channels",
        Some(("Cookie", &alice_cookie)),
        Some(json!({
            "name": "Ops Webhook",
            "channel_type": "webhook",
            "config": {
                "url": hook_url,
                "secret": hook_secret
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let ch_id = ch_create["channel"]["id"].as_str().unwrap().to_string();

    let (status, _, test_resp) = send_json(
        &app,
        "POST",
        &format!("/api/channels/{ch_id}/test"),
        Some(("Cookie", &alice_cookie)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "channel test failed: {test_resp}");
    assert_eq!(test_resp["delivered"], true);

    let hooks = captured.lock().await;
    assert_eq!(hooks.len(), 1);
    let received = &hooks[0];
    let sig_header = received
        .headers
        .get("x-pulserust-signature")
        .expect("X-PulseRust-Signature header")
        .to_str()
        .unwrap();
    let sig_hex = sig_header
        .strip_prefix("sha256=")
        .expect("sha256= prefix on signature");
    assert!(
        verify_hmac_sha256_hex(hook_secret, &received.body, sig_hex),
        "HMAC signature verification failed"
    );
    let hook_json: Value = serde_json::from_slice(&received.body).unwrap();
    assert_eq!(hook_json["app_name"], "PulseRust");
    assert_eq!(hook_json["event"], "test");
    drop(hooks);

    // 3. Status page creation for Alice (for isolation check)
    let (status, _, sp_create) = send_json(
        &app,
        "POST",
        "/api/status-pages",
        Some(("Cookie", &alice_cookie)),
        Some(json!({
            "slug": "alice-status",
            "title": "Alice Status",
            "monitor_ids": [hb_id]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let sp_id = sp_create["status_page"]["id"].as_str().unwrap().to_string();

    // 4. Multi-user isolation: Bob gets 404 accessing Alice's monitor, channel, and status page
    for (method, path) in [
        ("GET", format!("/api/monitors/{hb_id}")),
        ("PATCH", format!("/api/monitors/{hb_id}")),
        ("DELETE", format!("/api/monitors/{hb_id}")),
        ("POST", format!("/api/monitors/{hb_id}/toggle")),
        ("POST", format!("/api/channels/{ch_id}/test")),
        ("DELETE", format!("/api/channels/{ch_id}")),
        ("PATCH", format!("/api/status-pages/{sp_id}")),
        ("DELETE", format!("/api/status-pages/{sp_id}")),
    ] {
        let body = if method == "PATCH" {
            Some(json!({ "name": "hijack", "title": "hijack" }))
        } else {
            None
        };
        let (status, _, _) =
            send_json(&app, method, &path, Some(("Cookie", &bob_cookie)), body).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "expected 404 for Bob on {method} {path}"
        );
    }

    // Bob cannot attach Alice's channel to Bob's monitor
    let (status, _, _) = send_json(
        &app,
        "POST",
        "/api/monitors",
        Some(("Cookie", &bob_cookie)),
        Some(json!({
            "name": "Bob Monitor",
            "monitor_type": "heartbeat",
            "interval_secs": 60,
            "channel_ids": [ch_id]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    server_handle.abort();
}

#[tokio::test]
async fn monitor_patch_clearing_lock_eviction_and_bounds_regression() {
    let mock_router = Router::new().route(
        "/page",
        get(|| async { (StatusCode::OK, r#"<html><body><span class="tag">OK_TAG</span></body></html>"#) }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_router).await;
    });

    let cfg = make_test_config(true, true, "PulseRust");
    let state = init_app_state(cfg).await.expect("init test app state");
    let app = build_router(state.clone());

    let (cookie, _) = register_user(&app, "regression@example.com", "password123").await;
    let target_url = format!("http://{mock_addr}/page");

    // 1. Invalid bounds on POST /api/monitors return 400 Bad Request
    let invalid_create_cases = [
        json!({ "name": "Bad Interval", "monitor_type": "http", "url": target_url, "interval_secs": 86401 }),
        json!({ "name": "Timeout Too Low", "monitor_type": "http", "url": target_url, "timeout_ms": 99 }),
        json!({ "name": "Timeout Too High", "monitor_type": "http", "url": target_url, "timeout_ms": 120001 }),
        json!({ "name": "Retries Too High", "monitor_type": "http", "url": target_url, "confirm_retries": 21 }),
        json!({ "name": "SslWarn Too High", "monitor_type": "http", "url": target_url, "ssl_warn_days": 3651 }),
    ];
    for payload in invalid_create_cases {
        let (status, _, body) = send_json(
            &app,
            "POST",
            "/api/monitors",
            Some(("Cookie", &cookie)),
            Some(payload.clone()),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "expected 400 on POST with {payload}, got {body}"
        );
    }

    // Create web_change monitor with both keyword and css_selector populated
    let (status, _, created) = send_json(
        &app,
        "POST",
        "/api/monitors",
        Some(("Cookie", &cookie)),
        Some(json!({
            "name": "Watch Page",
            "monitor_type": "web_change",
            "url": target_url,
            "keyword": "OK_TAG",
            "css_selector": ".tag",
            "interval_secs": 60,
            "check_ssl": false
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "create failed: {created}");
    let mon_id = created["monitor"]["id"].as_str().unwrap().to_string();
    assert_eq!(created["monitor"]["keyword"], "OK_TAG");
    assert_eq!(created["monitor"]["css_selector"], ".tag");

    // 2. PATCH omitting keyword & css_selector preserves both
    let (status, _, patched_omit) = send_json(
        &app,
        "PATCH",
        &format!("/api/monitors/{mon_id}"),
        Some(("Cookie", &cookie)),
        Some(json!({ "name": "Watch Page Renamed" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "patch omit failed: {patched_omit}");
    assert_eq!(patched_omit["monitor"]["name"], "Watch Page Renamed");
    assert_eq!(patched_omit["monitor"]["keyword"], "OK_TAG");
    assert_eq!(patched_omit["monitor"]["css_selector"], ".tag");

    // PATCH explicitly passing null clears both to null
    let (status, _, patched_null) = send_json(
        &app,
        "PATCH",
        &format!("/api/monitors/{mon_id}"),
        Some(("Cookie", &cookie)),
        Some(json!({ "keyword": null, "css_selector": null })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "patch null failed: {patched_null}");
    assert!(patched_null["monitor"]["keyword"].is_null());
    assert!(patched_null["monitor"]["css_selector"].is_null());

    // Re-populate both, then verify passing "" clears both to null as well
    let (status, _, repop) = send_json(
        &app,
        "PATCH",
        &format!("/api/monitors/{mon_id}"),
        Some(("Cookie", &cookie)),
        Some(json!({ "keyword": "OK_TAG", "css_selector": ".tag" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(repop["monitor"]["keyword"], "OK_TAG");
    assert_eq!(repop["monitor"]["css_selector"], ".tag");

    let (status, _, patched_empty) = send_json(
        &app,
        "PATCH",
        &format!("/api/monitors/{mon_id}"),
        Some(("Cookie", &cookie)),
        Some(json!({ "keyword": "", "css_selector": "" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "patch empty failed: {patched_empty}");
    assert!(patched_empty["monitor"]["keyword"].is_null());
    assert!(patched_empty["monitor"]["css_selector"].is_null());

    // Invalid bounds on PATCH /api/monitors/:id return 400 Bad Request
    for payload in [
        json!({ "interval_secs": 86401 }),
        json!({ "timeout_ms": 99 }),
        json!({ "timeout_ms": 120001 }),
        json!({ "confirm_retries": 21 }),
        json!({ "ssl_warn_days": -1 }),
    ] {
        let (status, _, body) = send_json(
            &app,
            "PATCH",
            &format!("/api/monitors/{mon_id}"),
            Some(("Cookie", &cookie)),
            Some(payload.clone()),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "expected 400 on PATCH with {payload}, got {body}"
        );
    }

    // 3. check-now populates state.monitor_locks, DELETE evicts it
    let (status, _, check_res) = send_json(
        &app,
        "POST",
        &format!("/api/monitors/{mon_id}/check-now"),
        Some(("Cookie", &cookie)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "check-now failed: {check_res}");
    assert!(
        state.monitor_locks.lock().await.contains_key(&mon_id),
        "expected state.monitor_locks to contain monitor ID after check-now"
    );

    let (status, _, _) = send_json(
        &app,
        "DELETE",
        &format!("/api/monitors/{mon_id}"),
        Some(("Cookie", &cookie)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        !state.monitor_locks.lock().await.contains_key(&mon_id),
        "expected state.monitor_locks to evict monitor ID on DELETE"
    );

    server_handle.abort();
}

#[tokio::test]
async fn admin_user_management_plan_upgrade_lock_and_guardrails() {
    let app = setup_app(false, true, "PulseRust").await;

    // 1. First registered user is automatically promoted to admin; second user is not.
    let (admin_cookie, admin_reg) = register_user(&app, "admin@example.com", "password123").await;
    assert_eq!(admin_reg["user"]["is_admin"], true);
    assert_eq!(admin_reg["user"]["is_disabled"], false);
    let admin_id = admin_reg["user"]["id"].as_str().unwrap().to_string();

    let (user_cookie, user_reg) = register_user(&app, "member@example.com", "password123").await;
    assert_eq!(user_reg["user"]["is_admin"], false);
    assert_eq!(user_reg["user"]["plan"], "free");
    let user_id = user_reg["user"]["id"].as_str().unwrap().to_string();

    // Non-admin cannot access admin endpoints
    let (status, _, _) = send_json(
        &app,
        "GET",
        "/api/admin/users",
        Some(("Cookie", &user_cookie)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Member generates an API key before being locked
    let (status, _, key_res) = send_json(
        &app,
        "POST",
        "/api/auth/api-key",
        Some(("Cookie", &user_cookie)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let member_bearer = format!("Bearer {}", key_res["api_key"].as_str().unwrap());

    // Member creates a heartbeat monitor to verify monitor_count + free 60s interval limit
    let (status, _, _) = send_json(
        &app,
        "POST",
        "/api/monitors",
        Some(("Cookie", &user_cookie)),
        Some(json!({
            "name": "Member HB",
            "monitor_type": "heartbeat",
            "interval_secs": 30
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "free user should not allow 30s interval");

    let (status, _, hb_res) = send_json(
        &app,
        "POST",
        "/api/monitors",
        Some(("Cookie", &user_cookie)),
        Some(json!({
            "name": "Member HB",
            "monitor_type": "heartbeat",
            "interval_secs": 60
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "heartbeat create failed: {hb_res}");

    // 2. Admin lists users and stats
    let (status, _, list_res) = send_json(
        &app,
        "GET",
        "/api/admin/users",
        Some(("Cookie", &admin_cookie)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "admin list failed: {list_res}");
    assert_eq!(list_res["stats"]["total_users"], 2);
    assert_eq!(list_res["stats"]["pro_users"], 0);
    assert_eq!(list_res["stats"]["disabled_users"], 0);
    assert_eq!(list_res["stats"]["total_monitors"], 1);
    let member_row = list_res["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["id"] == user_id)
        .unwrap();
    assert_eq!(member_row["monitor_count"], 1);

    // 3. Upgrade member to pro -> min_interval_secs 30s immediately allowed
    let (status, _, patch_res) = send_json(
        &app,
        "PATCH",
        &format!("/api/admin/users/{user_id}"),
        Some(("Cookie", &admin_cookie)),
        Some(json!({ "plan": "pro" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "upgrade failed: {patch_res}");
    assert_eq!(patch_res["user"]["plan"], "pro");

    let (status, _, me_res) = send_json(
        &app,
        "GET",
        "/api/auth/me",
        Some(("Cookie", &user_cookie)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me_res["quotas"]["max_monitors"], 100);
    assert_eq!(me_res["quotas"]["min_interval_secs"], 30);

    let (status, _, hb_30) = send_json(
        &app,
        "POST",
        "/api/monitors",
        Some(("Cookie", &user_cookie)),
        Some(json!({
            "name": "Pro HB 30s",
            "monitor_type": "heartbeat",
            "interval_secs": 30
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "pro 30s monitor failed: {hb_30}");

    // 4. Lock member -> invalidates session, blocks API key, blocks login
    let (status, _, lock_res) = send_json(
        &app,
        "PATCH",
        &format!("/api/admin/users/{user_id}"),
        Some(("Cookie", &admin_cookie)),
        Some(json!({ "is_disabled": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(lock_res["user"]["is_disabled"], true);

    let (status, _, _) = send_json(
        &app,
        "GET",
        "/api/auth/me",
        Some(("Cookie", &user_cookie)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _, _) = send_json(
        &app,
        "GET",
        "/api/auth/me",
        Some(("Authorization", &member_bearer)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, _) = send_json(
        &app,
        "POST",
        "/api/auth/login",
        None,
        Some(json!({ "email": "member@example.com", "password": "password123" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Unlock allows login again
    let (status, _, unlock_res) = send_json(
        &app,
        "PATCH",
        &format!("/api/admin/users/{user_id}"),
        Some(("Cookie", &admin_cookie)),
        Some(json!({ "is_disabled": false })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(unlock_res["user"]["is_disabled"], false);

    let (status, _, _) = send_json(
        &app,
        "POST",
        "/api/auth/login",
        None,
        Some(json!({ "email": "member@example.com", "password": "password123" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 5. Self-guardrails for admin
    for payload in [
        json!({ "is_disabled": true }),
        json!({ "is_admin": false }),
    ] {
        let (status, _, _) = send_json(
            &app,
            "PATCH",
            &format!("/api/admin/users/{admin_id}"),
            Some(("Cookie", &admin_cookie)),
            Some(payload),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    let (status, _, _) = send_json(
        &app,
        "DELETE",
        &format!("/api/admin/users/{admin_id}"),
        Some(("Cookie", &admin_cookie)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 6. Delete member succeeds
    let (status, _, _) = send_json(
        &app,
        "DELETE",
        &format!("/api/admin/users/{user_id}"),
        Some(("Cookie", &admin_cookie)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, list_after) = send_json(
        &app,
        "GET",
        "/api/admin/users",
        Some(("Cookie", &admin_cookie)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list_after["stats"]["total_users"], 1);
    assert_eq!(list_after["stats"]["total_monitors"], 0);
}

#[tokio::test]
async fn incidents_endpoint_auth_isolation_filters_ordering_and_diffs() {
    let page_html = Arc::new(Mutex::new(
        r#"<html><body><div class="price">$19.99</div></body></html>"#.to_string(),
    ));
    let health_ok = Arc::new(Mutex::new(true));

    let mock_router = Router::new()
        .route(
            "/healthz",
            get({
                let ok_flag = health_ok.clone();
                move || {
                    let ok_flag = ok_flag.clone();
                    async move {
                        if *ok_flag.lock().await {
                            (StatusCode::OK, "OK")
                        } else {
                            (StatusCode::INTERNAL_SERVER_ERROR, "DOWN")
                        }
                    }
                }
            }),
        )
        .route(
            "/pricing",
            get({
                let st = page_html.clone();
                move || {
                    let st = st.clone();
                    async move {
                        let body = st.lock().await.clone();
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "text/html")],
                            body,
                        )
                    }
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_router).await;
    });

    let cfg = make_test_config(true, true, "PulseRust");
    let state = init_app_state(cfg).await.expect("init test app state");
    let app = build_router(state.clone());

    // 1. Unauthenticated requests return 401
    let (status, _, _) = send_json(&app, "GET", "/api/incidents", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (alice_cookie, _) = register_user(&app, "inc-alice@example.com", "password123").await;
    let (bob_cookie, _) = register_user(&app, "inc-bob@example.com", "password123").await;

    // 2. Alice creates an HTTP monitor and triggers an open then resolved downtime incident
    let (status, _, http_create) = send_json(
        &app,
        "POST",
        "/api/monitors",
        Some(("Cookie", &alice_cookie)),
        Some(json!({
            "name": "Alice API",
            "monitor_type": "http",
            "url": format!("http://{mock_addr}/healthz"),
            "confirm_retries": 1,
            "interval_secs": 60,
            "check_ssl": false
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let alice_http_id = http_create["monitor"]["id"].as_str().unwrap().to_string();

    *health_ok.lock().await = false;
    let (status, _, _) = send_json(
        &app,
        "POST",
        &format!("/api/monitors/{alice_http_id}/check-now"),
        Some(("Cookie", &alice_cookie)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Resolve downtime via passing check
    *health_ok.lock().await = true;
    let (status, _, _) = send_json(
        &app,
        "POST",
        &format!("/api/monitors/{alice_http_id}/check-now"),
        Some(("Cookie", &alice_cookie)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 3. Alice creates a Web-Change monitor and triggers a content_change incident with diffs
    let (status, _, wc_create) = send_json(
        &app,
        "POST",
        "/api/monitors",
        Some(("Cookie", &alice_cookie)),
        Some(json!({
            "name": "Pricing Watch",
            "monitor_type": "web_change",
            "url": format!("http://{mock_addr}/pricing"),
            "css_selector": ".price",
            "interval_secs": 60,
            "check_ssl": false
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let alice_wc_id = wc_create["monitor"]["id"].as_str().unwrap().to_string();

    // Baseline check
    let (status, _, _) = send_json(
        &app,
        "POST",
        &format!("/api/monitors/{alice_wc_id}/check-now"),
        Some(("Cookie", &alice_cookie)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Mutate HTML to emit content_change incident
    *page_html.lock().await =
        r#"<html><body><div class="price">$24.99</div></body></html>"#.to_string();
    let (status, _, _) = send_json(
        &app,
        "POST",
        &format!("/api/monitors/{alice_wc_id}/check-now"),
        Some(("Cookie", &alice_cookie)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 4. Deterministic timestamps & additional incidents (open ssl_expiry, open downtime on tie timestamp)
    // Normalize the two API-generated incidents to known timestamps so ordering is deterministic,
    // and insert an open ssl_expiry + an open downtime incident with identical started_at to test rowid DESC.
    sqlx::query("UPDATE incidents SET started_at = '2026-12-10T10:00:00Z', resolved_at = '2026-12-10T10:05:00Z' WHERE monitor_id = ? AND kind = 'downtime'")
        .bind(&alice_http_id)
        .execute(&state.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE incidents SET started_at = '2026-12-11T10:00:00Z', resolved_at = '2026-12-11T10:00:00Z' WHERE monitor_id = ? AND kind = 'content_change'")
        .bind(&alice_wc_id)
        .execute(&state.pool)
        .await
        .unwrap();

    // Insert open ssl_expiry (older rowid at 2026-12-12T12:00:00Z)
    sqlx::query(
        "INSERT INTO incidents (id, monitor_id, kind, summary, diff_before, diff_after, started_at, resolved_at) \
         VALUES ('inc-ssl-open', ?, 'ssl_expiry', 'Certificate expires in 5 days', NULL, NULL, '2026-12-12T12:00:00Z', NULL)",
    )
    .bind(&alice_http_id)
    .execute(&state.pool)
    .await
    .unwrap();

    // Insert open downtime (newer rowid at identical 2026-12-12T12:00:00Z)
    sqlx::query(
        "INSERT INTO incidents (id, monitor_id, kind, summary, diff_before, diff_after, started_at, resolved_at) \
         VALUES ('inc-down-open', ?, 'downtime', 'HTTP 503 Service Unavailable', NULL, NULL, '2026-12-12T12:00:00Z', NULL)",
    )
    .bind(&alice_http_id)
    .execute(&state.pool)
    .await
    .unwrap();

    // 5. Bob creates his own monitor & incident to verify strict user isolation
    let (status, _, bob_mon) = send_json(
        &app,
        "POST",
        "/api/monitors",
        Some(("Cookie", &bob_cookie)),
        Some(json!({
            "name": "Bob Private Service",
            "monitor_type": "heartbeat",
            "interval_secs": 60
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let bob_mon_id = bob_mon["monitor"]["id"].as_str().unwrap().to_string();
    sqlx::query(
        "INSERT INTO incidents (id, monitor_id, kind, summary, diff_before, diff_after, started_at, resolved_at) \
         VALUES ('inc-bob-only', ?, 'downtime', 'Heartbeat missed', NULL, NULL, '2026-12-15T00:00:00Z', NULL)",
    )
    .bind(&bob_mon_id)
    .execute(&state.pool)
    .await
    .unwrap();

    // Verify Bob only sees Bob's incident, and Alice never sees Bob's incident
    let (status, _, bob_res) =
        send_json(&app, "GET", "/api/incidents", Some(("Cookie", &bob_cookie)), None).await;
    assert_eq!(status, StatusCode::OK);
    let bob_list = bob_res["incidents"].as_array().unwrap();
    assert_eq!(bob_list.len(), 1);
    assert_eq!(bob_list[0]["id"], "inc-bob-only");
    assert_eq!(bob_list[0]["monitor_name"], "Bob Private Service");
    assert_eq!(bob_list[0]["monitor_type"], "heartbeat");

    let (status, _, alice_all) =
        send_json(&app, "GET", "/api/incidents", Some(("Cookie", &alice_cookie)), None).await;
    assert_eq!(status, StatusCode::OK);
    let all_list = alice_all["incidents"].as_array().unwrap();
    assert_eq!(all_list.len(), 4);
    assert!(!all_list.iter().any(|i| i["id"] == "inc-bob-only"));

    // Verify chronological DESC ordering (`started_at DESC, rowid DESC`)
    assert_eq!(all_list[0]["id"], "inc-down-open");
    assert_eq!(all_list[1]["id"], "inc-ssl-open");
    assert_eq!(all_list[2]["kind"], "content_change");
    assert_eq!(all_list[3]["kind"], "downtime");

    // Verify exact DTO fields & diff_before/diff_after on content_change
    let wc_inc = &all_list[2];
    assert!(wc_inc["id"].as_str().is_some());
    assert_eq!(wc_inc["monitor_id"], alice_wc_id);
    assert_eq!(wc_inc["monitor_name"], "Pricing Watch");
    assert_eq!(wc_inc["monitor_type"], "web_change");
    assert_eq!(wc_inc["kind"], "content_change");
    assert!(wc_inc["summary"].as_str().is_some());
    assert_eq!(wc_inc["diff_before"], "$19.99");
    assert_eq!(wc_inc["diff_after"], "$24.99");
    assert_eq!(wc_inc["started_at"], "2026-12-11T10:00:00Z");
    assert_eq!(wc_inc["resolved_at"], "2026-12-11T10:00:00Z");

    let open_inc = &all_list[0];
    assert_eq!(open_inc["monitor_name"], "Alice API");
    assert_eq!(open_inc["monitor_type"], "http");
    assert!(open_inc["diff_before"].is_null());
    assert!(open_inc["diff_after"].is_null());
    assert!(open_inc["resolved_at"].is_null());

    // 6. Status & kind filter matrix
    let filter_cases: &[(&str, usize, Option<&str>)] = &[
        ("/api/incidents?status=all&kind=all", 4, None),
        ("/api/incidents?status=open", 2, Some("inc-down-open")),
        ("/api/incidents?status=resolved", 2, None),
        ("/api/incidents?kind=downtime", 2, Some("inc-down-open")),
        ("/api/incidents?kind=ssl_expiry", 1, Some("inc-ssl-open")),
        ("/api/incidents?kind=content_change", 1, None),
        ("/api/incidents?status=open&kind=ssl_expiry", 1, Some("inc-ssl-open")),
        ("/api/incidents?status=resolved&kind=downtime", 1, None),
        ("/api/incidents?status=open&kind=content_change", 0, None),
    ];
    for (uri, expected_len, expected_first_id) in filter_cases {
        let (status, _, body) =
            send_json(&app, "GET", uri, Some(("Cookie", &alice_cookie)), None).await;
        assert_eq!(status, StatusCode::OK, "failed on {uri}: {body}");
        let items = body["incidents"].as_array().unwrap();
        assert_eq!(items.len(), *expected_len, "unexpected len for {uri}: {body}");
        if let Some(first_id) = expected_first_id {
            assert_eq!(items[0]["id"], *first_id, "unexpected first item for {uri}");
        }
    }

    // 7. Limit clamping (limit <= 0 clamps to 1; limit=2 caps to 2; limit=500 works)
    let (status, _, lim0) = send_json(
        &app,
        "GET",
        "/api/incidents?limit=0",
        Some(("Cookie", &alice_cookie)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(lim0["incidents"].as_array().unwrap().len(), 1);
    assert_eq!(lim0["incidents"][0]["id"], "inc-down-open");

    let (status, _, lim2) = send_json(
        &app,
        "GET",
        "/api/incidents?limit=2",
        Some(("Cookie", &alice_cookie)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(lim2["incidents"].as_array().unwrap().len(), 2);

    let (status, _, lim500) = send_json(
        &app,
        "GET",
        "/api/incidents?limit=500",
        Some(("Cookie", &alice_cookie)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(lim500["incidents"].as_array().unwrap().len(), 4);

    // 8. Invalid status or invalid kind returns 400 Bad Request
    for bad_uri in [
        "/api/incidents?status=closed",
        "/api/incidents?kind=latency",
        "/api/incidents?status=invalid&kind=downtime",
    ] {
        let (status, _, body) =
            send_json(&app, "GET", bad_uri, Some(("Cookie", &alice_cookie)), None).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "expected 400 for {bad_uri}, got {body}"
        );
    }

    server_handle.abort();
}

#[tokio::test]
async fn monitor_recent_checks_and_detail_latency_stats() {
    let cfg = make_test_config(false, true, "PulseRust");
    let state = init_app_state(cfg).await.expect("init test app state");
    let app = build_router(state.clone());

    let (cookie, _) = register_user(&app, "stats@example.com", "password123").await;
    let (status, _, mon_res) = send_json(
        &app,
        "POST",
        "/api/monitors",
        Some(("Cookie", &cookie)),
        Some(json!({
            "name": "Stats Monitor",
            "monitor_type": "heartbeat",
            "interval_secs": 60
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let mon_id = mon_res["monitor"]["id"].as_str().unwrap().to_string();

    // 1. Empty state: recent_checks is [] and latency_stats has sample_count=0 with null metrics
    let (status, _, list_empty) =
        send_json(&app, "GET", "/api/monitors", Some(("Cookie", &cookie)), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        list_empty["monitors"][0]["recent_checks"].as_array().unwrap().len(),
        0
    );

    let (status, _, detail_empty) = send_json(
        &app,
        "GET",
        &format!("/api/monitors/{mon_id}"),
        Some(("Cookie", &cookie)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail_empty["latency_stats"]["sample_count"], 0);
    assert!(detail_empty["latency_stats"]["p50_ms"].is_null());
    assert!(detail_empty["latency_stats"]["p95_ms"].is_null());
    assert!(detail_empty["latency_stats"]["max_ms"].is_null());
    assert!(detail_empty["latency_stats"]["min_ms"].is_null());

    // 2. Insert 25 checks with non-monotonic latencies forming {10, 20, ..., 250}
    let base_dt = Utc::now() - ChronoDuration::minutes(60);
    let mut expected_checks: Vec<(bool, i64, String)> = Vec::with_capacity(25);
    for i in 0..25_i64 {
        let latency_ms = ((i * 7 + 3) % 25 + 1) * 10;
        let is_up = i % 4 != 0;
        let checked_at = (base_dt + ChronoDuration::seconds(i * 10))
            .to_rfc3339_opts(SecondsFormat::Secs, true);
        sqlx::query(
            "INSERT INTO check_results (monitor_id, status_code, is_up, latency_ms, error_message, checked_at) \
             VALUES (?, 200, ?, ?, NULL, ?)",
        )
        .bind(&mon_id)
        .bind(if is_up { 1_i64 } else { 0_i64 })
        .bind(latency_ms)
        .bind(&checked_at)
        .execute(&state.pool)
        .await
        .unwrap();
        expected_checks.push((is_up, latency_ms, checked_at));
    }

    // GET /api/monitors returns last 20 checks ordered oldest -> newest, matching recent_latencies
    let (status, _, list_25) =
        send_json(&app, "GET", "/api/monitors", Some(("Cookie", &cookie)), None).await;
    assert_eq!(status, StatusCode::OK);
    let mon_dto = &list_25["monitors"][0];
    let recent_checks = mon_dto["recent_checks"].as_array().unwrap();
    let recent_latencies = mon_dto["recent_latencies"].as_array().unwrap();
    assert_eq!(recent_checks.len(), 20);
    assert_eq!(recent_latencies.len(), 20);

    for (idx, (exp_up, exp_lat, exp_ts)) in expected_checks[5..25].iter().enumerate() {
        assert_eq!(recent_checks[idx]["is_up"], *exp_up);
        assert_eq!(recent_checks[idx]["latency_ms"], *exp_lat);
        assert_eq!(recent_checks[idx]["checked_at"], *exp_ts);
        assert_eq!(recent_latencies[idx], *exp_lat);
    }

    // GET /api/monitors/{id} computes nearest-rank latency_stats over all 25 checks
    // Sorted = [10, 20, ..., 250]; n=25 => idx(0.50)=12 (130), idx(0.95)=23 (240), min=10, max=250
    let (status, _, detail_25) = send_json(
        &app,
        "GET",
        &format!("/api/monitors/{mon_id}"),
        Some(("Cookie", &cookie)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail_25["latency_stats"]["sample_count"], 25);
    assert_eq!(detail_25["latency_stats"]["min_ms"], 10);
    assert_eq!(detail_25["latency_stats"]["p50_ms"], 130);
    assert_eq!(detail_25["latency_stats"]["p95_ms"], 240);
    assert_eq!(detail_25["latency_stats"]["max_ms"], 250);
    assert_eq!(
        detail_25["monitor"]["recent_checks"].as_array().unwrap().len(),
        20
    );

    // 3. Insert 30 more newer checks (total 55); detail checks & latency_stats cap at 50 newest samples
    for i in 25..55_i64 {
        let latency_ms = 1000 + (i - 25);
        let checked_at = (base_dt + ChronoDuration::seconds(i * 10))
            .to_rfc3339_opts(SecondsFormat::Secs, true);
        sqlx::query(
            "INSERT INTO check_results (monitor_id, status_code, is_up, latency_ms, error_message, checked_at) \
             VALUES (?, 200, 1, ?, NULL, ?)",
        )
        .bind(&mon_id)
        .bind(latency_ms)
        .bind(&checked_at)
        .execute(&state.pool)
        .await
        .unwrap();
    }

    let (status, _, detail_55) = send_json(
        &app,
        "GET",
        &format!("/api/monitors/{mon_id}"),
        Some(("Cookie", &cookie)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail_55["checks"].as_array().unwrap().len(), 50);
    assert_eq!(detail_55["latency_stats"]["sample_count"], 50);
    assert_eq!(detail_55["latency_stats"]["max_ms"], 1029);
}

#[tokio::test]
async fn public_status_overall_uptime_90d_pct_empty_and_weighted_aggregate() {
    let cfg = make_test_config(false, true, "PulseRust");
    let state = init_app_state(cfg).await.expect("init test app state");
    let app = build_router(state.clone());

    let (cookie, _) = register_user(&app, "pub-uptime@example.com", "password123").await;

    let mut mon_ids = Vec::new();
    for name in ["Edge Gateway", "Worker Queue", "Billing API", "Unattached"] {
        let (status, _, res) = send_json(
            &app,
            "POST",
            "/api/monitors",
            Some(("Cookie", &cookie)),
            Some(json!({
                "name": name,
                "monitor_type": "heartbeat",
                "interval_secs": 60
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        mon_ids.push(res["monitor"]["id"].as_str().unwrap().to_string());
    }
    let (m1, m2, m3, m_unattached) = (&mon_ids[0], &mon_ids[1], &mon_ids[2], &mon_ids[3]);

    // Create public status page with first two monitors attached
    let (status, _, sp_res) = send_json(
        &app,
        "POST",
        "/api/status-pages",
        Some(("Cookie", &cookie)),
        Some(json!({
            "slug": "weighted-status",
            "title": "Weighted Status",
            "is_public": true,
            "monitor_ids": [m1, m2]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let sp_id = sp_res["status_page"]["id"].as_str().unwrap().to_string();

    // 1. 0 checks across attached monitors -> overall_uptime_90d_pct == 100.0
    let (status, _, pub_empty) = send_json(
        &app,
        "GET",
        "/api/public/status/weighted-status",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(pub_empty["overall_uptime_90d_pct"], 100.0);

    // 2. Unequal check counts:
    //    m1: 3 up / 3 total (100.0%)
    //    m2: 1 up / 7 total (14.29%)
    //    weighted aggregate = (3 + 1) / (3 + 7) = 4 / 10 = 40.0%
    //    (unweighted average would be 57.15%)
    let now = Utc::now();
    for idx in 0..3_i64 {
        let ts = (now - ChronoDuration::minutes(idx + 1))
            .to_rfc3339_opts(SecondsFormat::Secs, true);
        sqlx::query(
            "INSERT INTO check_results (monitor_id, status_code, is_up, latency_ms, error_message, checked_at) \
             VALUES (?, 200, 1, 20, NULL, ?)",
        )
        .bind(m1)
        .bind(&ts)
        .execute(&state.pool)
        .await
        .unwrap();
    }
    for idx in 0..7_i64 {
        let ts = (now - ChronoDuration::minutes(idx + 1))
            .to_rfc3339_opts(SecondsFormat::Secs, true);
        let is_up = if idx == 0 { 1_i64 } else { 0_i64 };
        sqlx::query(
            "INSERT INTO check_results (monitor_id, status_code, is_up, latency_ms, error_message, checked_at) \
             VALUES (?, 200, ?, 35, NULL, ?)",
        )
        .bind(m2)
        .bind(is_up)
        .bind(&ts)
        .execute(&state.pool)
        .await
        .unwrap();
    }

    // Insert an old (>90d) down check on m1 and a down check on unattached monitor; neither should count
    let old_ts = (now - ChronoDuration::days(95)).to_rfc3339_opts(SecondsFormat::Secs, true);
    sqlx::query(
        "INSERT INTO check_results (monitor_id, status_code, is_up, latency_ms, error_message, checked_at) \
         VALUES (?, 500, 0, 100, 'old', ?)",
    )
    .bind(m1)
    .bind(&old_ts)
    .execute(&state.pool)
    .await
    .unwrap();

    let recent_ts = (now - ChronoDuration::minutes(2)).to_rfc3339_opts(SecondsFormat::Secs, true);
    sqlx::query(
        "INSERT INTO check_results (monitor_id, status_code, is_up, latency_ms, error_message, checked_at) \
         VALUES (?, 500, 0, 100, 'unattached', ?)",
    )
    .bind(m_unattached)
    .bind(&recent_ts)
    .execute(&state.pool)
    .await
    .unwrap();

    let (status, _, pub_weighted) = send_json(
        &app,
        "GET",
        "/api/public/status/weighted-status",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(pub_weighted["overall_uptime_90d_pct"], 40.0);

    // 3. Attach m3 with 4 up checks -> total 8 up / 14 total = 57.1428... -> 57.14
    for idx in 0..4_i64 {
        let ts = (now - ChronoDuration::minutes(idx + 1))
            .to_rfc3339_opts(SecondsFormat::Secs, true);
        sqlx::query(
            "INSERT INTO check_results (monitor_id, status_code, is_up, latency_ms, error_message, checked_at) \
             VALUES (?, 200, 1, 15, NULL, ?)",
        )
        .bind(m3)
        .bind(&ts)
        .execute(&state.pool)
        .await
        .unwrap();
    }
    let (status, _, _) = send_json(
        &app,
        "PATCH",
        &format!("/api/status-pages/{sp_id}"),
        Some(("Cookie", &cookie)),
        Some(json!({ "monitor_ids": [m1, m2, m3] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, pub_rounded) = send_json(
        &app,
        "GET",
        "/api/public/status/weighted-status",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(pub_rounded["overall_uptime_90d_pct"], 57.14);
}

#[tokio::test]
async fn ui_light_contrast_tokens_and_static_invariants_regression() {
    let app = setup_app(false, true, "PulseRust").await;

    for uri in ["/", "/app", "/login", "/signup", "/status/regression-check"] {
        let (status, _, bytes) = send_req(
            &app,
            Request::builder().uri(uri).body(Body::empty()).unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "expected 200 on {uri}");
        let html = String::from_utf8(bytes).expect("valid UTF-8 HTML");
        let lower = html.to_ascii_lowercase();

        // 1. Zero em-dash (U+2014) and zero en-dash (U+2013)
        assert!(!html.contains('\u{2014}'), "unexpected U+2014 em-dash in {uri}");
        assert!(!html.contains('\u{2013}'), "unexpected U+2013 en-dash in {uri}");

        // 2. Zero .spinner definitions and zero pure #000000 / #ffffff
        assert!(!lower.contains(".spinner"), "unexpected .spinner class in {uri}");
        assert!(!lower.contains("#000000"), "unexpected pure #000000 in {uri}");
        assert!(!lower.contains("#ffffff"), "unexpected pure #ffffff in {uri}");

        // 3. Light mode WCAG AA contrast tokens present; old low-contrast tokens absent
        for expected_token in [
            "--accent-text: #9a3412",
            "--green-text: #166534",
            "--amber-text: #92400e",
            "--red-text: #991b1b",
        ] {
            assert!(
                lower.contains(expected_token),
                "missing light-mode contrast token '{expected_token}' in {uri}"
            );
        }
        for legacy_low_contrast in ["#15803d", "#b45309", "#c2410c", "#b91c1c"] {
            assert!(
                !lower.contains(legacy_low_contrast),
                "found legacy low-contrast color '{legacy_low_contrast}' in {uri}"
            );
        }

        // 4. Accessibility, motion, and theme hooks present
        for required_hook in [
            ":focus-visible",
            ":active",
            "prefers-reduced-motion",
            "prefers-color-scheme",
            "pulserust_theme",
        ] {
            assert!(
                html.contains(required_hook),
                "missing required hook '{required_hook}' in {uri}"
            );
        }
    }
}

#[tokio::test]
async fn landing_page_routes_hero_asset_and_self_hosted_unlimited_quotas() {
    let app = setup_app(false, true, "PulseRust").await;

    // 1. Landing page at / renders branding, repo/contact links, and auth entry links
    let (status, _, bytes) = send_req(
        &app,
        Request::builder().uri("/").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let landing_html = String::from_utf8(bytes).unwrap();
    for expected in [
        "Start Free",
        "/login",
        "/signup",
        "https://github.com/KhangLama/pulserust",
        "mailto:lamminhkhang123a@gmail.com",
        "SELF_HOSTED_UNLIMITED",
    ] {
        assert!(
            landing_html.contains(expected),
            "missing '{expected}' in landing HTML"
        );
    }
    assert!(!landing_html.contains("{{APP_NAME}}"));
    assert!(!landing_html.contains("{{REPO_URL}}"));
    assert!(!landing_html.contains("{{CONTACT_URL}}"));

    // 2. SPA routes /app, /login, /signup serve dashboard/auth HTML
    for route in ["/app", "/login", "/signup"] {
        let (status, _, bytes) = send_req(
            &app,
            Request::builder().uri(route).body(Body::empty()).unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "expected 200 on {route}");
        let html = String::from_utf8(bytes).unwrap();
        assert!(html.contains("auth-form"), "missing auth-form on {route}");
        assert!(html.contains("app-view"), "missing app-view on {route}");
    }

    // 3. Embedded hero WebP asset serves with image/webp
    let (status, headers, hero_bytes) = send_req(
        &app,
        Request::builder()
            .uri("/assets/hero.webp")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("image/webp")
    );
    assert!(hero_bytes.len() > 1000, "hero.webp unexpectedly small");

    // 4. SELF_HOSTED_UNLIMITED=true unlocks 10,000 monitors & 10s interval even on free plan
    let mut unlimited_cfg = make_test_config(false, true, "PulseRust");
    unlimited_cfg.self_hosted_unlimited = true;
    let unlimited_state = init_app_state(unlimited_cfg)
        .await
        .expect("init unlimited state");
    let unlimited_app = build_router(unlimited_state);

    let (status, _, pub_cfg) =
        send_json(&unlimited_app, "GET", "/api/public/config", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(pub_cfg["self_hosted_unlimited"], true);

    let (cookie, reg_body) =
        register_user(&unlimited_app, "selfhoster@example.com", "password123").await;
    assert_eq!(reg_body["user"]["plan"], "free");
    assert_eq!(reg_body["quotas"]["max_monitors"], 10000);
    assert_eq!(reg_body["quotas"]["min_interval_secs"], 10);

    for idx in 1..=6 {
        let (status, _, mon_body) = send_json(
            &unlimited_app,
            "POST",
            "/api/monitors",
            Some(("Cookie", &cookie)),
            Some(json!({
                "name": format!("SelfHost HB {idx}"),
                "monitor_type": "heartbeat",
                "interval_secs": 10
            })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "expected unlimited mode to allow monitor #{idx} at 10s interval: {mon_body}"
        );
    }
}

#[tokio::test]
async fn email_verification_gates_resources_and_unlocks_on_verify() {
    let mut cfg = make_test_config(false, true, "Pulse");
    cfg.require_email_verification = true;
    let state = init_app_state(cfg).await.expect("init verified-gate state");
    let app = build_router(state.clone());

    let (status, _, pub_cfg) = send_json(&app, "GET", "/api/public/config", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(pub_cfg["email_verification_required"], true);

    // First user becomes admin and is automatically email_verified = true
    let (admin_cookie, admin_reg) =
        register_user(&app, "admin@example.com", "password123").await;
    assert_eq!(admin_reg["user"]["is_admin"], true);
    assert_eq!(admin_reg["user"]["email_verified"], true);

    let (status, _, _) = send_json(
        &app,
        "POST",
        "/api/monitors",
        Some(("Cookie", &admin_cookie)),
        Some(json!({
            "name": "Admin HB",
            "monitor_type": "heartbeat",
            "interval_secs": 60
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Second user is a regular public signup -> email_verified = false
    let (user_cookie, user_reg) =
        register_user(&app, "newuser@example.com", "password123").await;
    assert_eq!(user_reg["user"]["is_admin"], false);
    assert_eq!(user_reg["user"]["email_verified"], false);
    assert_eq!(user_reg["verification_email_sent"], false);
    let user_id = user_reg["user"]["id"].as_str().unwrap().to_string();

    // Registration created a verification token row
    let token_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM email_verification_tokens WHERE user_id = ?")
            .bind(&user_id)
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert_eq!(token_count, 1);

    // Unverified user gets 403 on POST /api/monitors, /api/channels, /api/status-pages
    let (status, _, err_mon) = send_json(
        &app,
        "POST",
        "/api/monitors",
        Some(("Cookie", &user_cookie)),
        Some(json!({
            "name": "Blocked HB",
            "monitor_type": "heartbeat",
            "interval_secs": 60
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "expected 403, got {err_mon}");

    let (status, _, _) = send_json(
        &app,
        "POST",
        "/api/channels",
        Some(("Cookie", &user_cookie)),
        Some(json!({
            "name": "Blocked Webhook",
            "channel_type": "webhook",
            "config": { "url": "https://1.1.1.1/hook" }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, _) = send_json(
        &app,
        "POST",
        "/api/status-pages",
        Some(("Cookie", &user_cookie)),
        Some(json!({
            "slug": "blocked-page",
            "title": "Blocked Page"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Invalid token returns 400 HTML error page
    let (status, _, _) = send_req(
        &app,
        Request::builder()
            .uri("/verify-email?token=nonexistent_token")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Insert a known verification token for the user and verify via GET /verify-email?token=...
    let raw_token = "verify_test_token_abcdef123456";
    let token_hash = pulserust::security::sha256_hex(raw_token.as_bytes());
    let now = Utc::now();
    let created_at = now.to_rfc3339_opts(SecondsFormat::Secs, true);
    let expires_at = (now + ChronoDuration::hours(24)).to_rfc3339_opts(SecondsFormat::Secs, true);
    sqlx::query(
        "INSERT INTO email_verification_tokens (id, user_id, token_hash, expires_at, created_at) \
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind("tok-test-1")
    .bind(&user_id)
    .bind(&token_hash)
    .bind(&expires_at)
    .bind(&created_at)
    .execute(&state.pool)
    .await
    .unwrap();

    let (status, headers, _) = send_req(
        &app,
        Request::builder()
            .uri(format!("/verify-email?token={raw_token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(
        headers
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/app?verified=1")
    );

    // User is now verified and tokens are cleaned up
    let (status, _, me_body) =
        send_json(&app, "GET", "/api/auth/me", Some(("Cookie", &user_cookie)), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me_body["user"]["email_verified"], true);

    let remaining_tokens: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM email_verification_tokens WHERE user_id = ?")
            .bind(&user_id)
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert_eq!(remaining_tokens, 0);

    // Resend verification returns already_verified: true
    let (status, _, resend_body) = send_json(
        &app,
        "POST",
        "/api/auth/resend-verification",
        Some(("Cookie", &user_cookie)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(resend_body["ok"], true);
    assert_eq!(resend_body["already_verified"], true);

    // Verified user can now create a monitor (201)
    let (status, _, created_mon) = send_json(
        &app,
        "POST",
        "/api/monitors",
        Some(("Cookie", &user_cookie)),
        Some(json!({
            "name": "Unlocked HB",
            "monitor_type": "heartbeat",
            "interval_secs": 60
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "expected verified user to create monitor: {created_mon}"
    );
}

#[tokio::test]
async fn update_channel_preserves_secret_and_updates_fields() {
    let cfg = make_test_config(false, true, "Pulse");
    let state = init_app_state(cfg).await.expect("init channel-edit state");
    let app = build_router(state.clone());

    let (cookie, reg) = register_user(&app, "chan-edit@example.com", "password1234").await;
    assert_eq!(reg["user"]["email"], "chan-edit@example.com");

    let (status, _, created) = send_json(
        &app,
        "POST",
        "/api/channels",
        Some(("Cookie", &cookie)),
        Some(json!({
            "name": "Ops TG",
            "channel_type": "telegram",
            "config": {
                "bot_token": "123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11",
                "chat_id": "100200300"
            },
            "enabled": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "create channel failed: {created}");
    let ch_id = created["channel"]["id"].as_str().unwrap().to_string();

    // Update name, chat_id, enabled while omitting bot_token (or passing empty string)
    let (status, _, updated) = send_json(
        &app,
        "PATCH",
        &format!("/api/channels/{ch_id}"),
        Some(("Cookie", &cookie)),
        Some(json!({
            "name": "Ops TG Renamed",
            "config": {
                "bot_token": "",
                "chat_id": "-100999888777"
            },
            "enabled": false
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "patch channel failed: {updated}");
    assert_eq!(updated["channel"]["name"], "Ops TG Renamed");
    assert_eq!(updated["channel"]["enabled"], false);
    assert_eq!(updated["channel"]["config"]["chat_id"], "-100999888777");
    assert_eq!(updated["channel"]["config"]["has_bot_token"], true);

    // Confirm raw bot_token in DB is still preserved intact
    let stored_json: String =
        sqlx::query_scalar("SELECT config_json FROM notification_channels WHERE id = ?")
            .bind(&ch_id)
            .fetch_one(&state.pool)
            .await
            .unwrap();
    let stored: serde_json::Value = serde_json::from_str(&stored_json).unwrap();
    assert_eq!(
        stored["bot_token"],
        "123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11"
    );
}

#[tokio::test]
async fn google_oauth_config_and_start_redirect_and_invalid_state_rejected() {
    let mut cfg = make_test_config(false, true, "PulseRust");
    cfg.google_client_id = Some("test-google-client.apps.googleusercontent.com".to_string());
    cfg.google_client_secret = Some("test-google-secret".to_string());
    let state = init_app_state(cfg).await.expect("init app");
    let app = build_router(state);

    let (status, _, pub_cfg) = send_json(&app, "GET", "/api/public/config", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(pub_cfg["google_oauth_enabled"], true);

    let (status, headers, _) = send_req(
        &app,
        Request::builder()
            .method("GET")
            .uri("/api/auth/google")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    let location = headers.get(header::LOCATION).unwrap().to_str().unwrap();
    assert!(
        location.starts_with("https://accounts.google.com/o/oauth2/v2/auth?"),
        "unexpected redirect location: {location}"
    );
    assert!(location.contains("test-google-client.apps.googleusercontent.com"));
    let has_state_cookie = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|s| s.starts_with("pr_oauth_state="));
    assert!(has_state_cookie, "expected pr_oauth_state cookie");

    let (status, headers, _) = send_req(
        &app,
        Request::builder()
            .method("GET")
            .uri("/api/auth/google/callback?state=bad&code=123")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(
        headers.get(header::LOCATION).unwrap().to_str().unwrap(),
        "/app?auth_error=google_failed"
    );
}

#[tokio::test]
async fn google_oauth_upsert_handles_new_existing_unverified_and_disabled_users() {
    let mut cfg = make_test_config(false, true, "PulseRust");
    cfg.require_email_verification = true;
    let state = init_app_state(cfg).await.expect("init app");
    let app = build_router(state.clone());

    // 1. Seed first user as admin
    let (_admin_cookie, _admin_reg) =
        register_user(&app, "admin@example.com", "password123").await;

    // 2. Register an unverified regular user (has verification token)
    let (_user_cookie, user_reg) =
        register_user(&app, "existing@example.com", "password123").await;
    let existing_id = user_reg["user"]["id"].as_str().unwrap().to_string();
    assert_eq!(user_reg["user"]["email_verified"], false);

    // 3. Existing unverified user signs in via Google -> succeeds, verified = 1, tokens cleared
    let logged_in_id =
        pulserust::routes::auth::upsert_google_oauth_user(&state, "existing@example.com")
            .await
            .expect("existing unverified user should succeed");
    assert_eq!(logged_in_id, existing_id);

    let verified_flag: i64 = sqlx::query_scalar("SELECT email_verified FROM users WHERE id = ?")
        .bind(&existing_id)
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(verified_flag, 1);

    let token_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM email_verification_tokens WHERE user_id = ?")
            .bind(&existing_id)
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert_eq!(token_count, 0);

    // 4. Repeat Google sign-in on existing verified user returns same id
    let repeat_id =
        pulserust::routes::auth::upsert_google_oauth_user(&state, "existing@example.com")
            .await
            .expect("existing verified user should succeed");
    assert_eq!(repeat_id, existing_id);

    // 5. Brand-new Google user is created with email_verified = 1
    let new_id = pulserust::routes::auth::upsert_google_oauth_user(&state, "brandnew@example.com")
        .await
        .expect("new Google user should succeed");
    let new_verified: i64 = sqlx::query_scalar("SELECT email_verified FROM users WHERE id = ?")
        .bind(&new_id)
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(new_verified, 1);

    // 6. Disabled user is rejected with account_disabled
    sqlx::query("UPDATE users SET is_disabled = 1 WHERE id = ?")
        .bind(&new_id)
        .execute(&state.pool)
        .await
        .unwrap();
    let err = pulserust::routes::auth::upsert_google_oauth_user(&state, "brandnew@example.com")
        .await
        .unwrap_err();
    assert_eq!(err, "account_disabled");
}
