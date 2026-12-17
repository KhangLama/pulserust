use std::time::Duration;

use serde::Serialize;
use serde_json::Value;

use crate::checker::{build_pinned_http_client, ensure_rustls_provider, read_bounded_text};
use crate::models::{now_utc_rfc3339, NotificationChannelRow};
use crate::security::{
    hmac_sha256_hex, validate_telegram_bot_token, validate_telegram_chat_id, validate_target_url,
};

#[derive(Debug, Clone)]
pub enum AlertEvent {
    Down {
        monitor_name: String,
        target: String,
        summary: String,
    },
    Recovered {
        monitor_name: String,
        target: String,
        summary: String,
    },
    SslWarning {
        monitor_name: String,
        target: String,
        days_remaining: i64,
    },
    ContentChanged {
        monitor_name: String,
        target: String,
        before: String,
        after: String,
    },
    Test {
        channel_name: String,
    },
}

impl AlertEvent {
    pub fn event_type(&self) -> &'static str {
        match self {
            AlertEvent::Down { .. } => "down",
            AlertEvent::Recovered { .. } => "recovered",
            AlertEvent::SslWarning { .. } => "ssl_warning",
            AlertEvent::ContentChanged { .. } => "content_changed",
            AlertEvent::Test { .. } => "test",
        }
    }

    pub fn color_hex(&self) -> u32 {
        match self {
            AlertEvent::Down { .. } => 0xef4444,
            AlertEvent::Recovered { .. } => 0x22c55e,
            AlertEvent::SslWarning { .. } | AlertEvent::ContentChanged { .. } => 0xf59e0b,
            AlertEvent::Test { .. } => 0x3b82f6,
        }
    }

    pub fn title(&self, app_name: &str) -> String {
        match self {
            AlertEvent::Down { monitor_name, .. } => {
                format!("[{app_name}] DOWN: {monitor_name}")
            }
            AlertEvent::Recovered { monitor_name, .. } => {
                format!("[{app_name}] RECOVERED: {monitor_name}")
            }
            AlertEvent::SslWarning {
                monitor_name,
                days_remaining,
                ..
            } => format!("[{app_name}] SSL EXPIRING ({days_remaining}d): {monitor_name}"),
            AlertEvent::ContentChanged { monitor_name, .. } => {
                format!("[{app_name}] CONTENT CHANGED: {monitor_name}")
            }
            AlertEvent::Test { channel_name } => {
                format!("[{app_name}] Test Alert: {channel_name}")
            }
        }
    }

    pub fn description(&self) -> String {
        match self {
            AlertEvent::Down {
                monitor_name,
                target,
                summary,
            } => format!("Monitor: {monitor_name}\nTarget: {target}\nDetails: {summary}"),
            AlertEvent::Recovered {
                monitor_name,
                target,
                summary,
            } => format!("Monitor: {monitor_name}\nTarget: {target}\nDetails: {summary}"),
            AlertEvent::SslWarning {
                monitor_name,
                target,
                days_remaining,
            } => format!(
                "Monitor: {monitor_name}\nTarget: {target}\nSSL certificate expires in {days_remaining} day(s)."
            ),
            AlertEvent::ContentChanged {
                monitor_name,
                target,
                before,
                after,
            } => format!(
                "Monitor: {monitor_name}\nTarget: {target}\nBefore: {before}\nAfter: {after}"
            ),
            AlertEvent::Test { channel_name } => {
                format!("Notification channel '{channel_name}' is configured and working.")
            }
        }
    }

    pub fn html_message(&self, app_name: &str) -> String {
        let app = html_escape(app_name);
        match self {
            AlertEvent::Down {
                monitor_name,
                target,
                summary,
            } => format!(
                "<b>[{}] DOWN</b>\nMonitor: <b>{}</b>\nTarget: <code>{}</code>\nDetails: {}",
                app,
                html_escape(monitor_name),
                html_escape(target),
                html_escape(summary)
            ),
            AlertEvent::Recovered {
                monitor_name,
                target,
                summary,
            } => format!(
                "<b>[{}] RECOVERED</b>\nMonitor: <b>{}</b>\nTarget: <code>{}</code>\nDetails: {}",
                app,
                html_escape(monitor_name),
                html_escape(target),
                html_escape(summary)
            ),
            AlertEvent::SslWarning {
                monitor_name,
                target,
                days_remaining,
            } => format!(
                "<b>[{}] SSL WARNING</b>\nMonitor: <b>{}</b>\nTarget: <code>{}</code>\nExpires in: <b>{}</b> day(s)",
                app,
                html_escape(monitor_name),
                html_escape(target),
                days_remaining
            ),
            AlertEvent::ContentChanged {
                monitor_name,
                target,
                before,
                after,
            } => format!(
                "<b>[{}] CONTENT CHANGED</b>\nMonitor: <b>{}</b>\nTarget: <code>{}</code>\nBefore: <pre>{}</pre>\nAfter: <pre>{}</pre>",
                app,
                html_escape(monitor_name),
                html_escape(target),
                html_escape(before),
                html_escape(after)
            ),
            AlertEvent::Test { channel_name } => format!(
                "<b>[{}] TEST ALERT</b>\nChannel: <b>{}</b> is configured and working.",
                app,
                html_escape(channel_name)
            ),
        }
    }
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

#[derive(Serialize)]
struct WebhookPayload<'a> {
    app_name: &'a str,
    event: &'a str,
    title: String,
    description: String,
    timestamp: String,
}

pub async fn send_channel_alert(
    channel: &NotificationChannelRow,
    event: &AlertEvent,
    app_name: &str,
    allow_private: bool,
) -> Result<(), String> {
    let backoff_delays = [
        Duration::from_millis(0),
        Duration::from_millis(500),
        Duration::from_millis(1500),
    ];

    let mut last_err = String::from("Unknown delivery error");
    for (attempt, delay) in backoff_delays.iter().enumerate() {
        if !delay.is_zero() {
            tokio::time::sleep(*delay).await;
        }
        match send_once(channel, event, app_name, allow_private).await {
            Ok(()) => return Ok(()),
            Err(e) => {
                tracing::warn!(
                    "Notification attempt {} failed for channel {} ({}): {}",
                    attempt + 1,
                    channel.id,
                    channel.channel_type,
                    e
                );
                last_err = e;
            }
        }
    }

    Err(last_err)
}

async fn send_once(
    channel: &NotificationChannelRow,
    event: &AlertEvent,
    app_name: &str,
    allow_private: bool,
) -> Result<(), String> {
    ensure_rustls_provider();
    let cfg: Value = serde_json::from_str(&channel.config_json)
        .map_err(|e| format!("Invalid channel config JSON: {e}"))?;
    let timeout = Duration::from_secs(10);

    match channel.channel_type.as_str() {
        "telegram" => {
            let bot_token = cfg
                .get("bot_token")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Missing telegram bot_token".to_string())?;
            let chat_id = cfg
                .get("chat_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Missing telegram chat_id".to_string())?;

            validate_telegram_bot_token(bot_token)?;
            validate_telegram_chat_id(chat_id)?;

            let url = format!("https://api.telegram.org/bot{bot_token}/sendMessage");
            let client = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(timeout)
                .build()
                .map_err(|e| format!("Failed building Telegram client: {e}"))?;

            let body = serde_json::json!({
                "chat_id": chat_id,
                "text": event.html_message(app_name),
                "parse_mode": "HTML"
            });

            let resp = client
                .post(&url)
                .json(&body)
                .send()
                .await
                .map_err(|e| format!("Telegram request error: {e}"))?;

            if !resp.status().is_success() {
                let status = resp.status();
                let txt = read_bounded_text(resp, 4096).await.unwrap_or_default();
                return Err(format!("Telegram returned {status}: {txt}"));
            }
            Ok(())
        }
        "discord" => {
            let webhook_url = cfg
                .get("webhook_url")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Missing discord webhook_url".to_string())?;

            let validated = validate_target_url(webhook_url, allow_private)
                .await
                .map_err(|e| format!("Discord URL blocked: {e}"))?;

            let client = build_pinned_http_client(&validated, timeout)?;
            let body = serde_json::json!({
                "embeds": [{
                    "title": event.title(app_name),
                    "description": event.description(),
                    "color": event.color_hex(),
                    "timestamp": now_utc_rfc3339()
                }]
            });

            let resp = client
                .post(validated.url)
                .json(&body)
                .send()
                .await
                .map_err(|e| format!("Discord request error: {e}"))?;

            if !resp.status().is_success() {
                let status = resp.status();
                let txt = read_bounded_text(resp, 4096).await.unwrap_or_default();
                return Err(format!("Discord returned {status}: {txt}"));
            }
            Ok(())
        }
        "webhook" => {
            let url = cfg
                .get("url")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Missing webhook url".to_string())?;
            let secret = cfg
                .get("secret")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());

            let validated = validate_target_url(url, allow_private)
                .await
                .map_err(|e| format!("Webhook URL blocked: {e}"))?;

            let client = build_pinned_http_client(&validated, timeout)?;
            let payload = WebhookPayload {
                app_name,
                event: event.event_type(),
                title: event.title(app_name),
                description: event.description(),
                timestamp: now_utc_rfc3339(),
            };
            let body_bytes = serde_json::to_vec(&payload)
                .map_err(|e| format!("Failed serializing webhook payload: {e}"))?;

            let mut req = client
                .post(validated.url)
                .header("Content-Type", "application/json");
            if let Some(sec) = secret {
                let sig = hmac_sha256_hex(sec, &body_bytes);
                req = req.header("X-PulseRust-Signature", format!("sha256={sig}"));
            }

            let resp = req
                .body(body_bytes)
                .send()
                .await
                .map_err(|e| format!("Webhook request error: {e}"))?;

            if !resp.status().is_success() {
                let status = resp.status();
                let txt = read_bounded_text(resp, 4096).await.unwrap_or_default();
                return Err(format!("Webhook returned {status}: {txt}"));
            }
            Ok(())
        }
        other => Err(format!("Unsupported channel type: {other}")),
    }
}
