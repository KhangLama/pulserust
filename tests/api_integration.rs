use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::extract::State as AxumState;
use axum::http::{header, HeaderMap, Request, Response, StatusCode};
use axum::routing::{get, post};
use axum::Router;
use chrono::Utc;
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
