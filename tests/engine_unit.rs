use pulserust::checker::{extract_web_change, validate_css_selector};
use pulserust::scheduler::{
    evaluate_incident_transition, IncidentTransitionInput, IncidentTransitionOutput,
};
use pulserust::security::{is_forbidden_ip, sha256_hex, validate_target_url, SecurityError};
use std::net::IpAddr;

#[tokio::test]
async fn ssrf_guard_blocks_private_loopback_metadata_and_invalid_schemes() {
    let blocked_urls = [
        "http://127.0.0.1",
        "http://127.0.0.1:8080/health",
        "http://localhost",
        "http://localhost:3000/api",
        "http://sub.localhost/test",
        "http://10.0.0.1",
        "http://172.16.0.1",
        "http://172.31.255.254",
        "http://192.168.1.1",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://0.0.0.0/",
        "http://100.64.0.1/",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::127.0.0.1]/",
        "http://[fe80::1]/",
        "http://[fc00::1]/",
        "file:///etc/passwd",
        "ftp://8.8.8.8/file",
        "http://user:pass@8.8.8.8/",
    ];

    for raw in blocked_urls {
        let res = validate_target_url(raw, false).await;
        assert!(
            res.is_err(),
            "Expected SSRF guard to block URL '{raw}', but got: {res:?}"
        );
    }

    assert!(matches!(
        validate_target_url("file:///etc/passwd", false).await,
        Err(SecurityError::UnsupportedScheme)
    ));
    assert!(matches!(
        validate_target_url("http://user:pass@8.8.8.8/", false).await,
        Err(SecurityError::EmbeddedCredentials)
    ));
}

#[tokio::test]
async fn ssrf_guard_allows_public_ip_literals_and_validates_ip_ranges() {
    let allowed_urls = ["https://1.1.1.1/", "https://93.184.216.34/", "http://8.8.8.8/"];
    for raw in allowed_urls {
        let res = validate_target_url(raw, false).await;
        assert!(
            res.is_ok(),
            "Expected public IP literal '{raw}' to be allowed, got: {res:?}"
        );
    }

    // Verify allow_private = true permits loopback for local test mocks
    let local_ok = validate_target_url("http://127.0.0.1:8080/health", true).await;
    assert!(local_ok.is_ok());

    // Direct IP classification checks
    let forbidden_ips: [&str; 11] = [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "::1",
        "::ffff:127.0.0.1",
        "::127.0.0.1",
        "fe80::1",
    ];
    for ip_str in forbidden_ips {
        let ip: IpAddr = ip_str.parse().expect("valid ip literal");
        assert!(is_forbidden_ip(ip), "Expected IP {ip_str} to be forbidden");
    }

    for public_ip in ["1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"] {
        let ip: IpAddr = public_ip.parse().expect("valid public ip");
        assert!(
            !is_forbidden_ip(ip),
            "Expected IP {public_ip} to be allowed"
        );
    }
}

#[test]
fn web_change_extractor_normalizes_whitespace_hashes_and_detects_diffs() {
    let html_v1 = r#"
        <html>
            <body>
                <header>Ignored Header</header>
                <div class="card">
                    <span class="price">  $19.99
                        USD </span>
                </div>
            </body>
        </html>
    "#;
    let snap_v1 = extract_web_change(html_v1, Some(".price")).expect("valid selector");
    assert_eq!(snap_v1.content_snippet, "$19.99 USD");
    assert_eq!(snap_v1.content_hash, sha256_hex(b"$19.99 USD"));

    // Identical normalized text with different whitespace/markup produces identical hash
    let html_v1_reformatted = r#"<html><body><span class="price">$19.99 USD</span></body></html>"#;
    let snap_v1_reformatted =
        extract_web_change(html_v1_reformatted, Some(".price")).expect("valid selector");
    assert_eq!(snap_v1.content_hash, snap_v1_reformatted.content_hash);

    // Content change produces different hash & snippet
    let html_v2 = r#"<html><body><span class="price">  $24.99   USD </span></body></html>"#;
    let snap_v2 = extract_web_change(html_v2, Some(".price")).expect("valid selector");
    assert_eq!(snap_v2.content_snippet, "$24.99 USD");
    assert_ne!(snap_v1.content_hash, snap_v2.content_hash);
}

#[test]
fn web_change_extractor_falls_back_to_body_and_rejects_invalid_selectors() {
    let html = "<html><head><title>Ignored Title</title></head><body><h1>Hello</h1><p>  World  </p></body></html>";

    let snap_none = extract_web_change(html, None).expect("body fallback");
    let snap_empty = extract_web_change(html, Some("   ")).expect("empty selector fallback");
    assert_eq!(snap_none.content_snippet, "Hello World");
    assert_eq!(snap_none, snap_empty);

    // Reject invalid CSS selector syntax
    assert!(extract_web_change(html, Some("div[[invalid")).is_err());
    assert!(validate_css_selector("div[[invalid").is_err());
    assert!(validate_css_selector(".price > span").is_ok());
    assert!(validate_css_selector("").is_ok());

    // Snippet truncation is char-boundary safe at 500 chars
    let long_text = "é".repeat(650);
    let long_html = format!("<html><body><p>{long_text}</p></body></html>");
    let snap_long = extract_web_change(&long_html, Some("p")).expect("valid selector");
    assert_eq!(snap_long.content_snippet.chars().count(), 500);
}

fn base_transition_input() -> IncidentTransitionInput {
    IncidentTransitionInput {
        current_status: "up".to_string(),
        consecutive_failures: 0,
        confirm_retries: 2,
        has_open_downtime: false,
        has_open_ssl_expiry: false,
        check_ssl: false,
        ssl_warn_days: 14,
        ssl_days_remaining: None,
        last_content_hash: None,
        last_content_snippet: None,
        is_up: true,
        error_message: None,
        new_content_hash: None,
        new_content_snippet: None,
    }
}

#[test]
fn incident_state_machine_handles_transient_failure_threshold_dedup_and_recovery() {
    // 1. Transient single failure (confirm_retries = 2, consecutive_failures: 0 -> 1)
    let transient = evaluate_incident_transition(&IncidentTransitionInput {
        current_status: "up".to_string(),
        consecutive_failures: 0,
        confirm_retries: 2,
        has_open_downtime: false,
        is_up: false,
        error_message: Some("timeout".to_string()),
        ..base_transition_input()
    });
    assert_eq!(
        transient,
        IncidentTransitionOutput {
            new_status: "up".to_string(),
            new_consecutive_failures: 1,
            open_downtime: false,
            resolve_downtime: false,
            open_ssl_expiry: false,
            resolve_ssl_expiry: false,
            record_content_change: None,
            update_content_baseline: None,
        }
    );

    // 2. Reaching confirm_retries = 2 (1 -> 2) transitions to down & opens downtime incident
    let confirmed_down = evaluate_incident_transition(&IncidentTransitionInput {
        current_status: "up".to_string(),
        consecutive_failures: 1,
        confirm_retries: 2,
        has_open_downtime: false,
        is_up: false,
        error_message: Some("HTTP 502".to_string()),
        ..base_transition_input()
    });
    assert_eq!(confirmed_down.new_status, "down");
    assert_eq!(confirmed_down.new_consecutive_failures, 2);
    assert!(confirmed_down.open_downtime);
    assert!(!confirmed_down.resolve_downtime);

    // 3. Additional failure while incident already open does NOT open a duplicate incident
    let still_down = evaluate_incident_transition(&IncidentTransitionInput {
        current_status: "down".to_string(),
        consecutive_failures: 2,
        confirm_retries: 2,
        has_open_downtime: true,
        is_up: false,
        error_message: Some("HTTP 502".to_string()),
        ..base_transition_input()
    });
    assert_eq!(still_down.new_status, "down");
    assert_eq!(still_down.new_consecutive_failures, 3);
    assert!(!still_down.open_downtime);
    assert!(!still_down.resolve_downtime);

    // 4. Recovery after down resets consecutive_failures and resolves open downtime incident
    let recovered = evaluate_incident_transition(&IncidentTransitionInput {
        current_status: "down".to_string(),
        consecutive_failures: 3,
        confirm_retries: 2,
        has_open_downtime: true,
        is_up: true,
        ..base_transition_input()
    });
    assert_eq!(recovered.new_status, "up");
    assert_eq!(recovered.new_consecutive_failures, 0);
    assert!(!recovered.open_downtime);
    assert!(recovered.resolve_downtime);
}

#[test]
fn incident_state_machine_handles_ssl_warnings_and_web_change_baselines() {
    // SSL warning opens when days <= ssl_warn_days and resolves when > ssl_warn_days
    let ssl_warn = evaluate_incident_transition(&IncidentTransitionInput {
        check_ssl: true,
        ssl_warn_days: 14,
        ssl_days_remaining: Some(10),
        has_open_ssl_expiry: false,
        is_up: true,
        ..base_transition_input()
    });
    assert!(ssl_warn.open_ssl_expiry);
    assert!(!ssl_warn.resolve_ssl_expiry);

    let ssl_renewed = evaluate_incident_transition(&IncidentTransitionInput {
        check_ssl: true,
        ssl_warn_days: 14,
        ssl_days_remaining: Some(85),
        has_open_ssl_expiry: true,
        is_up: true,
        ..base_transition_input()
    });
    assert!(!ssl_renewed.open_ssl_expiry);
    assert!(ssl_renewed.resolve_ssl_expiry);

    // Web-change: first UP check sets baseline without content_change incident
    let baseline = evaluate_incident_transition(&IncidentTransitionInput {
        last_content_hash: None,
        last_content_snippet: None,
        is_up: true,
        new_content_hash: Some("hash1".to_string()),
        new_content_snippet: Some("$19.99".to_string()),
        ..base_transition_input()
    });
    assert_eq!(baseline.record_content_change, None);
    assert_eq!(
        baseline.update_content_baseline,
        Some(("hash1".to_string(), "$19.99".to_string()))
    );

    // Subsequent UP check with changed hash records before/after diff & updates baseline
    let changed = evaluate_incident_transition(&IncidentTransitionInput {
        last_content_hash: Some("hash1".to_string()),
        last_content_snippet: Some("$19.99".to_string()),
        is_up: true,
        new_content_hash: Some("hash2".to_string()),
        new_content_snippet: Some("$24.99".to_string()),
        ..base_transition_input()
    });
    assert_eq!(
        changed.record_content_change,
        Some(("$19.99".to_string(), "$24.99".to_string()))
    );
    assert_eq!(
        changed.update_content_baseline,
        Some(("hash2".to_string(), "$24.99".to_string()))
    );
}
