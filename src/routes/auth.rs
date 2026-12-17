use axum::extract::State;
use axum::http::header::SET_COOKIE;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use chrono::{Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::models::{format_utc_rfc3339, now_utc_rfc3339, QuotasDto, UserDto, UserRow};
use crate::routes::{api_err, ApiResult};
use crate::security::{
    build_clear_session_cookie_header, build_set_session_cookie_header,
    create_signed_session_cookie_value, extract_session_cookie_value, generate_api_key,
    generate_random_hex, hash_password, parse_and_verify_session_cookie, quotas_for_plan,
    sha256_hex, verify_dummy_password, verify_password, AuthUser, OptionalClientIp,
    MAX_PASSWORD_LEN, SESSION_TTL_SECS,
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
}

#[derive(Serialize)]
pub struct ApiKeyResponse {
    pub api_key: String,
    pub api_key_prefix: String,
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

    let insert_res = sqlx::query(
        "INSERT INTO users (id, email, password_hash, plan, is_admin, is_disabled, created_at) \
         VALUES (?, ?, ?, ?, CASE WHEN NOT EXISTS (SELECT 1 FROM users) THEN 1 ELSE ? END, 0, ?)",
    )
    .bind(&user_id)
    .bind(&email)
    .bind(&password_hash)
    .bind(&plan)
    .bind(env_admin)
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

    let is_admin: i64 = sqlx::query_scalar("SELECT is_admin FROM users WHERE id = ?")
        .bind(&user_id)
        .fetch_one(&state.pool)
        .await
        .unwrap_or(env_admin);

    let cookie_header = create_session_cookie(&state, &user_id).await?;
    let user_dto = UserDto {
        id: user_id,
        email,
        plan: plan.clone(),
        api_key_prefix: None,
        is_admin: is_admin != 0,
        is_disabled: false,
        created_at,
    };
    let quotas = quotas_for_plan(&plan, &state.config);

    let mut resp = (
        StatusCode::CREATED,
        Json(AuthResponse {
            user: user_dto,
            quotas,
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
        "SELECT id, email, password_hash, plan, api_key_hash, api_key_prefix, is_admin, is_disabled, created_at FROM users WHERE email = ?",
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
