use std::env;

pub const DEFAULT_DEV_SECRET: &str = "pulserust-dev-secret-change-in-production";

#[derive(Debug, Clone)]
pub struct Config {
    pub port: u16,
    pub database_url: String,
    pub app_name: String,
    pub app_url: String,
    pub app_secret: String,
    pub allow_registration: bool,
    pub max_concurrent_checks: usize,
    pub raw_retention_days: i64,
    pub allow_private_targets: bool,
    pub admin_emails: Vec<String>,
    pub self_hosted_unlimited: bool,
    pub contact_url: String,
    pub repo_url: String,
    pub resend_api_key: Option<String>,
    pub mail_from: String,
    pub require_email_verification: bool,
    pub google_client_id: Option<String>,
    pub google_client_secret: Option<String>,
}

impl Config {
    pub fn from_env() -> Self {
        let port = env::var("PORT")
            .ok()
            .and_then(|v| v.trim().parse::<u16>().ok())
            .unwrap_or(8080);

        let database_url = env::var("DATABASE_URL")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "sqlite://./data/pulserust.db?mode=rwc".to_string());

        let app_name = env::var("APP_NAME")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "PulseRust".to_string());

        let app_url = env::var("APP_URL")
            .ok()
            .map(|v| v.trim().trim_end_matches('/').to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "http://localhost:8080".to_string());

        let app_secret = match env::var("APP_SECRET") {
            Ok(v) if !v.trim().is_empty() => v,
            _ => {
                tracing::warn!(
                    "APP_SECRET is unset or empty; using insecure development fallback secret. Set APP_SECRET in production!"
                );
                DEFAULT_DEV_SECRET.to_string()
            }
        };

        let allow_registration = env::var("ALLOW_REGISTRATION")
            .ok()
            .map(|v| parse_bool_env(&v, true))
            .unwrap_or(true);

        let max_concurrent_checks = env::var("MAX_CONCURRENT_CHECKS")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(64)
            .max(1);

        let raw_retention_days = env::var("RAW_RETENTION_DAYS")
            .ok()
            .and_then(|v| v.trim().parse::<i64>().ok())
            .unwrap_or(7)
            .max(1);

        let admin_emails = env::var("ADMIN_EMAILS")
            .ok()
            .map(|v| {
                v.split(',')
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        let self_hosted_unlimited = env::var("SELF_HOSTED_UNLIMITED")
            .ok()
            .map(|v| parse_bool_env(&v, false))
            .unwrap_or(false);

        let contact_url = env::var("CONTACT_URL")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| {
                "mailto:lamminhkhang123a@gmail.com?subject=PulseRust%20Pro%20Upgrade".to_string()
            });

        let repo_url = env::var("REPO_URL")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "https://github.com/KhangLama/pulserust".to_string());

        let resend_api_key = env::var("RESEND_API_KEY")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());

        let mail_from = env::var("MAIL_FROM")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "Pulse <noreply@khanglam.id.vn>".to_string());

        let require_email_verification = env::var("REQUIRE_EMAIL_VERIFICATION")
            .ok()
            .map(|v| parse_bool_env(&v, resend_api_key.is_some()))
            .unwrap_or_else(|| resend_api_key.is_some());

        let google_client_id = env::var("GOOGLE_CLIENT_ID")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());

        let google_client_secret = env::var("GOOGLE_CLIENT_SECRET")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());

        Self {
            port,
            database_url,
            app_name,
            app_url,
            app_secret,
            allow_registration,
            max_concurrent_checks,
            raw_retention_days,
            // Production invariant: never read an SSRF bypass flag from environment variables.
            allow_private_targets: false,
            admin_emails,
            self_hosted_unlimited,
            contact_url,
            repo_url,
            resend_api_key,
            mail_from,
            require_email_verification,
            google_client_id,
            google_client_secret,
        }
    }

    /// Test-only helper to allow checks/webhooks against local mock TcpListener targets.
    pub fn with_allow_private_targets_for_test(mut self, allow: bool) -> Self {
        self.allow_private_targets = allow;
        self
    }

    pub fn is_https(&self) -> bool {
        self.app_url.starts_with("https://")
    }

    pub fn google_oauth_enabled(&self) -> bool {
        self.google_client_id.is_some() && self.google_client_secret.is_some()
    }
}

fn parse_bool_env(val: &str, default: bool) -> bool {
    match val.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => true,
        "false" | "0" | "no" => false,
        _ => default,
    }
}
