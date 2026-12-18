use axum::extract::{Query, State};
use axum::http::header::{CONTENT_TYPE, LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse};
use axum::Json;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use std::time::Duration;
use uuid::Uuid;

use crate::mailer;
use crate::models::{format_utc_rfc3339, now_utc_rfc3339, QuotasDto, UserDto, UserRow};
use crate::routes::{api_err, ApiResult};
use crate::security::{
    build_clear_oauth_state_cookie_header, build_clear_session_cookie_header,
    build_set_oauth_state_cookie_header, build_set_session_cookie_header,
    create_signed_oauth_state, create_signed_session_cookie_value,
    extract_oauth_state_cookie_value, extract_session_cookie_value, generate_api_key,
    generate_random_hex, hash_password, parse_and_verify_session_cookie, quotas_for_plan,
    sha256_hex, verify_dummy_password, verify_password, verify_signed_oauth_state, AuthUser,
    OptionalClientIp, MAX_PASSWORD_LEN, SESSION_TTL_SECS,
};
use crate::AppState;

#[derive(Deserialize)]
pub struct AuthPayload {
    pub email: String,
    pub password: String,
}

#[derive(Serialize)]
pub struct AuthResponse {
    pub user: UserDto,
    pub quotas: QuotasDto,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification_email_sent: Option<bool>,
}

#[derive(Serialize)]
pub struct ApiKeyResponse {
    pub api_key: String,
    pub api_key_prefix: String,
}

#[derive(Deserialize)]
pub struct VerifyEmailQuery {
    pub token: Option<String>,
}

#[derive(FromRow)]
struct EmailVerificationTokenRow {
    user_id: String,
    expires_at: String,
}

fn verification_error_html(app_name: &str, title: &str, message: &str) -> Html<String> {
    let escape = |s: &str| -> String {
        let mut out = String::with_capacity(s.len());
        for ch in s.chars() {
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
    };
    let app_esc = escape(app_name);
    let title_esc = escape(title);
    let msg_esc = escape(message);
    Html(format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\" /><meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" />\
         <title>{title_esc} - {app_esc}</title></head>\
         <body style=\"margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#09090b;color:#f4f4f5;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;padding:24px;\">\
         <div style=\"max-width:460px;width:100%;background:#111115;border:1px solid #27272f;border-top:2px solid #f97316;border-radius:12px;padding:28px;\">\
         <h1 style=\"margin:0 0 10px;font-size:20px;\">{title_esc}</h1>\
         <p style=\"margin:0 0 20px;color:#a1a1aa;line-height:1.5;\">{msg_esc}</p>\
         <a href=\"/app\" style=\"display:inline-block;background:#f97316;color:#09090b;font-weight:600;text-decoration:none;padding:9px 16px;border-radius:6px;\">Back to {app_esc}</a>\
         </div></body></html>"
    ))
}

async fn create_verification_token(
    state: &AppState,
    user_id: &str,
) -> Result<String, (StatusCode, Json<crate::models::ApiError>)> {
    let token_id = Uuid::new_v4().to_string();
    let raw_token = generate_random_hex(32);
    let token_hash = sha256_hex(raw_token.as_bytes());
    let now = Utc::now();
    let created_at = format_utc_rfc3339(now);
    let expires_at = format_utc_rfc3339(now + ChronoDuration::hours(24));

    sqlx::query(
        "INSERT INTO email_verification_tokens (id, user_id, token_hash, expires_at, created_at) \
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(&token_id)
    .bind(user_id)
    .bind(&token_hash)
    .bind(&expires_at)
    .bind(&created_at)
    .execute(&state.pool)
    .await
    .map_err(|e| {
        api_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to create verification token: {e}"),
        )
    })?;

    Ok(format!(
        "{}/verify-email?token={}",
        state.config.app_url.trim_end_matches('/'),
        raw_token
    ))
}

fn is_valid_email(email: &str) -> bool {
    let trimmed = email.trim();
    if trimmed.len() < 3 || trimmed.len() > 254 || trimmed.contains(char::is_whitespace) {
        return false;
    }
    let Some((local, domain)) = trimmed.split_once('@') else {
        return false;
    };
    !local.is_empty() && !domain.is_empty() && !domain.contains('@')
}

async fn create_session_cookie(state: &AppState, user_id: &str) -> Result<String, (StatusCode, Json<crate::models::ApiError>)> {
    let session_id = Uuid::new_v4().to_string();
    let raw_token = generate_random_hex(32);
    let token_hash = sha256_hex(raw_token.as_bytes());
    let now = Utc::now();
    let now_str = format_utc_rfc3339(now);
    let expires_str = format_utc_rfc3339(now + ChronoDuration::seconds(SESSION_TTL_SECS));

    sqlx::query(
        "INSERT INTO sessions (id, user_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(&session_id)
    .bind(user_id)
    .bind(&token_hash)
    .bind(&expires_str)
    .bind(&now_str)
    .execute(&state.pool)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("Session creation failed: {e}")))?;

    let cookie_val = create_signed_session_cookie_value(&raw_token, &state.config.app_secret);
    Ok(build_set_session_cookie_header(
        &cookie_val,
        state.config.is_https(),
    ))
}

pub async fn register(
    State(state): State<AppState>,
    OptionalClientIp(client_ip): OptionalClientIp,
    Json(payload): Json<AuthPayload>,
) -> ApiResult<impl IntoResponse> {
    if !state.rate_limiter.check(&client_ip).await {
        return Err(api_err(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many authentication attempts; please try again later",
        ));
    }

    if !state.config.allow_registration {
        return Err(api_err(
            StatusCode::FORBIDDEN,
            "Public registration is disabled",
        ));
    }

    let email = payload.email.trim().to_ascii_lowercase();
    if !is_valid_email(&email) {
        return Err(api_err(StatusCode::BAD_REQUEST, "Invalid email address"));
    }

    if payload.password.len() < 8 {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "Password must be at least 8 characters",
        ));
    }
    if payload.password.len() > MAX_PASSWORD_LEN {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "Password must be at most 128 characters",
        ));
    }

    let existing: Option<String> = sqlx::query_scalar("SELECT id FROM users WHERE email = ?")
        .bind(&email)
        .fetch_optional(&state.pool)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    if existing.is_some() {
        return Err(api_err(StatusCode::CONFLICT, "Email is already registered"));
    }

    let password_hash = hash_password(&payload.password)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let user_id = Uuid::new_v4().to_string();
    let created_at = now_utc_rfc3339();
    let plan = "free".to_string();
    let env_admin: i64 = if state.config.admin_emails.contains(&email) {
        1
    } else {
        0
    };
    let require_verification: i64 = if state.config.require_email_verification {
        1
    } else {
        0
    };

    let insert_res = sqlx::query(
        "INSERT INTO users (id, email, password_hash, plan, is_admin, is_disabled, email_verified, created_at) \
         VALUES (?, ?, ?, ?, CASE WHEN NOT EXISTS (SELECT 1 FROM users) THEN 1 ELSE ? END, 0, \
                 CASE WHEN NOT EXISTS (SELECT 1 FROM users) OR ? != 0 OR ? = 0 THEN 1 ELSE 0 END, ?)",
    )
    .bind(&user_id)
    .bind(&email)
    .bind(&password_hash)
    .bind(&plan)
    .bind(env_admin)
    .bind(env_admin)
    .bind(require_verification)
    .bind(&created_at)
    .execute(&state.pool)
    .await;

    if let Err(e) = insert_res {
        let msg = e.to_string();
        if msg.contains("UNIQUE") {
            return Err(api_err(StatusCode::CONFLICT, "Email is already registered"));
        }
        return Err(api_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to create user: {msg}"),
        ));
    }

    #[derive(FromRow)]
    struct RegisteredFlags {
        is_admin: i64,
        email_verified: i64,
    }

    let flags = sqlx::query_as::<_, RegisteredFlags>(
        "SELECT is_admin, email_verified FROM users WHERE id = ?",
    )
    .bind(&user_id)
    .fetch_one(&state.pool)
    .await
    .unwrap_or(RegisteredFlags {
        is_admin: env_admin,
        email_verified: if !state.config.require_email_verification || env_admin != 0 {
            1
        } else {
            0
        },
    });

    let mut verification_email_sent: Option<bool> = None;
    if flags.email_verified == 0 {
        match create_verification_token(&state, &user_id).await {
            Ok(verify_url) => {
                match mailer::send_verification_email(&state.config, &email, &verify_url).await {
                    Ok(()) => {
                        verification_email_sent = Some(true);
                    }
                    Err(err) => {
                        verification_email_sent = Some(false);
                        tracing::warn!(
                            "Failed to send verification email during registration for {}: {}",
                            email,
                            err
                        );
                    }
                }
            }
            Err((_code, err)) => {
                verification_email_sent = Some(false);
                tracing::warn!(
                    "Failed to create verification token during registration for {}: {}",
                    email,
                    err.error
                );
            }
        }
    }

    let cookie_header = create_session_cookie(&state, &user_id).await?;
    let user_dto = UserDto {
        id: user_id,
        email,
        plan: plan.clone(),
        api_key_prefix: None,
        is_admin: flags.is_admin != 0,
        is_disabled: false,
        email_verified: flags.email_verified != 0,
        created_at,
    };
    let quotas = quotas_for_plan(&plan, &state.config);

    let mut resp = (
        StatusCode::CREATED,
        Json(AuthResponse {
            user: user_dto,
            quotas,
            verification_email_sent,
        }),
    )
        .into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie_header) {
        resp.headers_mut().insert(SET_COOKIE, hv);
    }

    Ok(resp)
}

pub async fn login(
    State(state): State<AppState>,
    OptionalClientIp(client_ip): OptionalClientIp,
    Json(payload): Json<AuthPayload>,
) -> ApiResult<impl IntoResponse> {
    if !state.rate_limiter.check(&client_ip).await {
        return Err(api_err(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many authentication attempts; please try again later",
        ));
    }

    let email = payload.email.trim().to_ascii_lowercase();
    if !state.email_auth_limiter.check(&email).await {
        return Err(api_err(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many login attempts for this account; please try again later",
        ));
    }
    if payload.password.len() > MAX_PASSWORD_LEN {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "Password must be at most 128 characters",
        ));
    }
    let user: Option<UserRow> = sqlx::query_as(
        "SELECT id, email, password_hash, plan, api_key_hash, api_key_prefix, is_admin, is_disabled, email_verified, created_at FROM users WHERE email = ?",
    )
    .bind(&email)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let Some(user) = user else {
        verify_dummy_password(&payload.password);
        return Err(api_err(
            StatusCode::UNAUTHORIZED,
            "Invalid email or password",
        ));
    };

    if !verify_password(&payload.password, &user.password_hash) {
        return Err(api_err(
            StatusCode::UNAUTHORIZED,
            "Invalid email or password",
        ));
    }

    if user.is_disabled != 0 {
        return Err(api_err(StatusCode::FORBIDDEN, "Account is disabled"));
    }

    let cookie_header = create_session_cookie(&state, &user.id).await?;
    let user_dto = UserDto::from(&user);
    let quotas = quotas_for_plan(&user.plan, &state.config);

    let mut resp = (
        StatusCode::OK,
        Json(AuthResponse {
            user: user_dto,
            quotas,
            verification_email_sent: None,
        }),
    )
        .into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie_header) {
        resp.headers_mut().insert(SET_COOKIE, hv);
    }

    Ok(resp)
}

pub async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<impl IntoResponse> {
    if let Some(cookie_val) = extract_session_cookie_value(&headers) {
        if let Some(raw_token) =
            parse_and_verify_session_cookie(&cookie_val, &state.config.app_secret)
        {
            let token_hash = sha256_hex(raw_token.as_bytes());
            let _ = sqlx::query("DELETE FROM sessions WHERE token_hash = ?")
                .bind(&token_hash)
                .execute(&state.pool)
                .await;
        }
    }

    let clear_cookie = build_clear_session_cookie_header(state.config.is_https());
    let mut resp = (StatusCode::OK, Json(serde_json::json!({ "ok": true }))).into_response();
    if let Ok(hv) = HeaderValue::from_str(&clear_cookie) {
        resp.headers_mut().insert(SET_COOKIE, hv);
    }
    Ok(resp)
}

pub async fn me(State(state): State<AppState>, auth_user: AuthUser) -> Json<AuthResponse> {
    let quotas = quotas_for_plan(&auth_user.plan, &state.config);
    Json(AuthResponse {
        user: auth_user.to_user_dto(),
        quotas,
        verification_email_sent: None,
    })
}

pub async fn regenerate_api_key(
    State(state): State<AppState>,
    auth_user: AuthUser,
) -> ApiResult<Json<ApiKeyResponse>> {
    let (api_key, prefix, hash) = generate_api_key();

    sqlx::query("UPDATE users SET api_key_hash = ?, api_key_prefix = ? WHERE id = ?")
        .bind(&hash)
        .bind(&prefix)
        .bind(&auth_user.id)
        .execute(&state.pool)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Json(ApiKeyResponse {
        api_key,
        api_key_prefix: prefix,
    }))
}

pub async fn verify_email(
    State(state): State<AppState>,
    Query(query): Query<VerifyEmailQuery>,
) -> impl IntoResponse {
    let raw_token = query.token.as_deref().map(str::trim).unwrap_or("");
    if raw_token.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            verification_error_html(
                &state.config.app_name,
                "Invalid verification link",
                "This verification link is missing a token. Please sign in and request a new verification email.",
            ),
        )
            .into_response();
    }

    let token_hash = sha256_hex(raw_token.as_bytes());
    let row: Option<EmailVerificationTokenRow> = sqlx::query_as(
        "SELECT user_id, expires_at FROM email_verification_tokens WHERE token_hash = ?",
    )
    .bind(&token_hash)
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten();

    let Some(token_row) = row else {
        return (
            StatusCode::BAD_REQUEST,
            verification_error_html(
                &state.config.app_name,
                "Invalid or expired link",
                "This verification link is invalid or has already been used. Please sign in to check your status or request a new email.",
            ),
        )
            .into_response();
    };

    let is_expired = DateTime::parse_from_rfc3339(&token_row.expires_at)
        .map(|dt| dt.with_timezone(&Utc) < Utc::now())
        .unwrap_or(true);
    if is_expired {
        let _ = sqlx::query("DELETE FROM email_verification_tokens WHERE token_hash = ?")
            .bind(&token_hash)
            .execute(&state.pool)
            .await;
        return (
            StatusCode::BAD_REQUEST,
            verification_error_html(
                &state.config.app_name,
                "Verification link expired",
                "This verification link has expired. Please sign in and click 'Resend verification email' to get a fresh link.",
            ),
        )
            .into_response();
    }

    if let Err(e) = sqlx::query("UPDATE users SET email_verified = 1 WHERE id = ?")
        .bind(&token_row.user_id)
        .execute(&state.pool)
        .await
    {
        tracing::error!("Failed to mark user verified: {e}");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            verification_error_html(
                &state.config.app_name,
                "Verification failed",
                "An unexpected error occurred while verifying your email. Please try again.",
            ),
        )
            .into_response();
    }

    let _ = sqlx::query("DELETE FROM email_verification_tokens WHERE user_id = ?")
        .bind(&token_row.user_id)
        .execute(&state.pool)
        .await;

    (StatusCode::FOUND, [(LOCATION, "/app?verified=1")]).into_response()
}

pub async fn resend_verification(
    State(state): State<AppState>,
    auth_user: AuthUser,
) -> ApiResult<Json<serde_json::Value>> {
    if auth_user.email_verified {
        return Ok(Json(serde_json::json!({
            "ok": true,
            "already_verified": true
        })));
    }

    let limiter_key = format!("verify:{}", auth_user.email);
    if !state.email_auth_limiter.check(&limiter_key).await {
        return Err(api_err(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many verification email requests; please try again later",
        ));
    }

    let verify_url = create_verification_token(&state, &auth_user.id).await?;
    if let Err(err) = mailer::send_verification_email(&state.config, &auth_user.email, &verify_url).await {
        tracing::warn!(
            "Failed to resend verification email to {}: {}",
            auth_user.email,
            err
        );
        return Err(api_err(
            StatusCode::BAD_GATEWAY,
            format!("Failed to send verification email: {err}"),
        ));
    }

    Ok(Json(serde_json::json!({
        "ok": true,
        "already_verified": false
    })))
}

#[derive(Deserialize)]
pub struct GoogleCallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
}

#[derive(Deserialize)]
struct GoogleTokenResponse {
    access_token: Option<String>,
}

#[derive(Deserialize)]
struct GoogleUserInfoResponse {
    email: Option<String>,
    email_verified: Option<bool>,
}

fn google_auth_error_redirect(reason: &str, is_https: bool) -> axum::response::Response {
    let clear_state = build_clear_oauth_state_cookie_header(is_https);
    let target = format!("/app?auth_error={reason}");
    let mut resp = (StatusCode::FOUND, [(LOCATION, target)]).into_response();
    if let Ok(hv) = HeaderValue::from_str(&clear_state) {
        resp.headers_mut().insert(SET_COOKIE, hv);
    }
    resp
}

pub async fn google_auth_start(
    State(state): State<AppState>,
    OptionalClientIp(client_ip): OptionalClientIp,
) -> axum::response::Response {
    if !state.config.google_oauth_enabled() {
        return StatusCode::NOT_FOUND.into_response();
    }
    if !state.rate_limiter.check(&client_ip).await {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(crate::models::ApiError::new(
                "Too many authentication attempts; please try again later",
            )),
        )
            .into_response();
    }

    let Some(client_id) = state.config.google_client_id.as_deref() else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let oauth_state = create_signed_oauth_state(&state.config.app_secret);
    let redirect_uri = format!("{}/api/auth/google/callback", state.config.app_url);
    let Ok(auth_url) = url::Url::parse_with_params(
        "https://accounts.google.com/o/oauth2/v2/auth",
        &[
            ("client_id", client_id),
            ("redirect_uri", redirect_uri.as_str()),
            ("response_type", "code"),
            ("scope", "openid email profile"),
            ("state", oauth_state.as_str()),
            ("prompt", "select_account"),
        ],
    ) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };

    let cookie_header = build_set_oauth_state_cookie_header(&oauth_state, state.config.is_https());
    let mut resp = (StatusCode::FOUND, [(LOCATION, auth_url.to_string())]).into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie_header) {
        resp.headers_mut().insert(SET_COOKIE, hv);
    }
    resp
}

#[derive(FromRow)]
struct GoogleExistingUserRow {
    id: String,
    is_disabled: i64,
    email_verified: i64,
}

pub async fn upsert_google_oauth_user(state: &AppState, email: &str) -> Result<String, &'static str> {
    let existing = match sqlx::query_as::<_, GoogleExistingUserRow>(
        "SELECT id, is_disabled, email_verified FROM users WHERE email = ?",
    )
    .bind(email)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(row) => row,
        Err(e) => {
            tracing::error!("DB error during Google login: {e}");
            return Err("google_failed");
        }
    };

    if let Some(user) = existing {
        if user.is_disabled != 0 {
            return Err("account_disabled");
        }
        if user.email_verified == 0 {
            let _ = sqlx::query("UPDATE users SET email_verified = 1 WHERE id = ?")
                .bind(&user.id)
                .execute(&state.pool)
                .await;
            let _ = sqlx::query("DELETE FROM email_verification_tokens WHERE user_id = ?")
                .bind(&user.id)
                .execute(&state.pool)
                .await;
        }
        return Ok(user.id);
    }

    if !state.config.allow_registration {
        return Err("registration_disabled");
    }

    let new_id = Uuid::new_v4().to_string();
    let created_at = now_utc_rfc3339();
    let env_admin: i64 = if state.config.admin_emails.contains(&email.to_string()) {
        1
    } else {
        0
    };
    let random_pw = generate_random_hex(32);
    let Ok(password_hash) = hash_password(&random_pw) else {
        return Err("google_failed");
    };

    if let Err(e) = sqlx::query(
        "INSERT INTO users (id, email, password_hash, plan, is_admin, is_disabled, email_verified, created_at) \
         VALUES (?, ?, ?, 'free', CASE WHEN NOT EXISTS (SELECT 1 FROM users) THEN 1 ELSE ? END, 0, 1, ?)",
    )
    .bind(&new_id)
    .bind(email)
    .bind(&password_hash)
    .bind(env_admin)
    .bind(&created_at)
    .execute(&state.pool)
    .await
    {
        tracing::error!("Failed to create user via Google OAuth: {e}");
        return Err("google_failed");
    }

    Ok(new_id)
}

pub async fn google_auth_callback(
    State(state): State<AppState>,
    OptionalClientIp(client_ip): OptionalClientIp,
    headers: HeaderMap,
    Query(query): Query<GoogleCallbackQuery>,
) -> axum::response::Response {
    let is_https = state.config.is_https();
    if !state.config.google_oauth_enabled() {
        return google_auth_error_redirect("google_failed", is_https);
    }
    if !state.rate_limiter.check(&client_ip).await {
        return google_auth_error_redirect("rate_limited", is_https);
    }

    let Some(client_id) = state.config.google_client_id.as_deref() else {
        return google_auth_error_redirect("google_failed", is_https);
    };
    let Some(client_secret) = state.config.google_client_secret.as_deref() else {
        return google_auth_error_redirect("google_failed", is_https);
    };

    let code = query.code.as_deref().map(str::trim).unwrap_or("");
    let state_param = query.state.as_deref().map(str::trim).unwrap_or("");
    let cookie_state = extract_oauth_state_cookie_value(&headers).unwrap_or_default();

    if code.is_empty()
        || state_param.is_empty()
        || state_param != cookie_state.trim()
        || !verify_signed_oauth_state(state_param, &state.config.app_secret)
    {
        return google_auth_error_redirect("google_failed", is_https);
    }

    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
    else {
        return google_auth_error_redirect("google_failed", is_https);
    };

    let redirect_uri = format!("{}/api/auth/google/callback", state.config.app_url);
    let form_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("code", code)
        .append_pair("client_id", client_id)
        .append_pair("client_secret", client_secret)
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("grant_type", "authorization_code")
        .finish();

    let token_resp = match client
        .post("https://oauth2.googleapis.com/token")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(form_body)
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => {
            tracing::warn!("Google token exchange failed with status {}", r.status());
            return google_auth_error_redirect("google_failed", is_https);
        }
        Err(e) => {
            tracing::warn!("Google token exchange request failed: {e}");
            return google_auth_error_redirect("google_failed", is_https);
        }
    };

    let Ok(token_json) = token_resp.json::<GoogleTokenResponse>().await else {
        return google_auth_error_redirect("google_failed", is_https);
    };
    let Some(access_token) = token_json
        .access_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return google_auth_error_redirect("google_failed", is_https);
    };

    let userinfo_resp = match client
        .get("https://openidconnect.googleapis.com/v1/userinfo")
        .bearer_auth(access_token)
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => {
            tracing::warn!("Google userinfo failed with status {}", r.status());
            return google_auth_error_redirect("google_failed", is_https);
        }
        Err(e) => {
            tracing::warn!("Google userinfo request failed: {e}");
            return google_auth_error_redirect("google_failed", is_https);
        }
    };

    let Ok(userinfo) = userinfo_resp.json::<GoogleUserInfoResponse>().await else {
        return google_auth_error_redirect("google_failed", is_https);
    };

    let email = userinfo
        .email
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if !userinfo.email_verified.unwrap_or(false) || !is_valid_email(&email) {
        return google_auth_error_redirect("google_failed", is_https);
    }

    let user_id = match upsert_google_oauth_user(&state, &email).await {
        Ok(id) => id,
        Err(reason) => return google_auth_error_redirect(reason, is_https),
    };

    let Ok(session_cookie) = create_session_cookie(&state, &user_id).await else {
        return google_auth_error_redirect("google_failed", is_https);
    };
    let clear_state = build_clear_oauth_state_cookie_header(is_https);

    let mut resp = (StatusCode::FOUND, [(LOCATION, "/app")]).into_response();
    if let Ok(hv) = HeaderValue::from_str(&session_cookie) {
        resp.headers_mut().append(SET_COOKIE, hv);
    }
    if let Ok(hv) = HeaderValue::from_str(&clear_state) {
        resp.headers_mut().append(SET_COOKIE, hv);
    }
    resp
}
