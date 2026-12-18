use std::time::Duration;

use serde::Serialize;

use crate::config::Config;

#[derive(Serialize)]
struct ResendEmailPayload<'a> {
    from: &'a str,
    to: [&'a str; 1],
    subject: String,
    html: String,
    text: String,
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

pub async fn send_verification_email(
    config: &Config,
    to_email: &str,
    verify_url: &str,
) -> Result<(), String> {
    let api_key = config
        .resend_api_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "RESEND_API_KEY is not configured".to_string())?;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| format!("Failed to build HTTP client: {e}"))?;

    let app_name = config.app_name.trim();
    let app_name_esc = html_escape(app_name);
    let url_esc = html_escape(verify_url);

    let subject = format!("Verify your {app_name} email");
    let text = format!(
        "Welcome to {app_name}!\n\n\
         Verify your email address by visiting the link below (valid for 24 hours):\n\
         {verify_url}\n\n\
         If you did not create an account, you can safely ignore this email."
    );
    let html = format!(
        "<!DOCTYPE html><html><body style=\"font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#f4f4f5;color:#18181b;padding:24px;\">\
         <div style=\"max-width:520px;margin:0 auto;background:#fafafa;border:1px solid #d4d4d8;border-radius:10px;padding:28px;\">\
         <h2 style=\"margin:0 0 12px;font-size:20px;\">Verify your {app_name_esc} email</h2>\
         <p style=\"margin:0 0 18px;line-height:1.5;color:#3f3f46;\">Click the button below to verify your email address and activate your workspace. This link is valid for 24 hours.</p>\
         <p style=\"margin:0 0 20px;\"><a href=\"{url_esc}\" style=\"display:inline-block;background:#f97316;color:#09090b;font-weight:600;text-decoration:none;padding:10px 18px;border-radius:6px;\">Verify Email Address</a></p>\
         <p style=\"margin:0 0 8px;font-size:12px;color:#52525b;\">Or copy and paste this URL into your browser:</p>\
         <p style=\"margin:0;font-size:12px;word-break:break-all;color:#9a3412;\">{url_esc}</p>\
         </div></body></html>"
    );

    let payload = ResendEmailPayload {
        from: &config.mail_from,
        to: [to_email],
        subject,
        html,
        text,
    };

    let resp = client
        .post("https://api.resend.com/emails")
        .bearer_auth(api_key)
        .json(&payload)
        .send()
        .await
        .map_err(|e| format!("Resend request failed: {e}"))?;

    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        let snippet: String = body.chars().take(300).collect();
        return Err(format!("Resend API returned {status}: {snippet}"));
    }

    Ok(())
}
