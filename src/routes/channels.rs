use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::models::{now_utc_rfc3339, ChannelDto, NotificationChannelRow};
use crate::notifier::{send_channel_alert, AlertEvent};
use crate::routes::{api_err, require_verified_email, ApiResult};
use crate::security::{
    validate_discord_webhook_url, validate_target_url, validate_telegram_bot_token,
    validate_telegram_chat_id, AuthUser,
};
use crate::AppState;

#[derive(Deserialize)]
pub struct CreateChannelPayload {
    pub name: String,
    pub channel_type: String,
    pub config: Value,
    pub enabled: Option<bool>,
}

#[derive(Deserialize)]
pub struct UpdateChannelPayload {
    pub name: Option<String>,
    pub config: Option<Value>,
    pub enabled: Option<bool>,
}

#[derive(Serialize)]
pub struct ListChannelsResponse {
    pub channels: Vec<ChannelDto>,
}

#[derive(Serialize)]
pub struct SingleChannelResponse {
    pub channel: ChannelDto,
}

#[derive(Serialize)]
pub struct TestChannelResponse {
    pub ok: bool,
    pub delivered: bool,
}

pub async fn list_channels(
    State(state): State<AppState>,
    auth_user: AuthUser,
) -> ApiResult<Json<ListChannelsResponse>> {
    let rows: Vec<NotificationChannelRow> = sqlx::query_as(
        "SELECT * FROM notification_channels WHERE user_id = ? ORDER BY created_at DESC",
    )
    .bind(&auth_user.id)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let channels = rows.iter().map(ChannelDto::from).collect();
    Ok(Json(ListChannelsResponse { channels }))
}

async fn validate_channel_config(
    channel_type: &str,
    config: &Value,
    allow_private_targets: bool,
) -> Result<(), (StatusCode, Json<crate::models::ApiError>)> {
    match channel_type {
        "telegram" => {
            let bot_token = config
                .get("bot_token")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    api_err(
                        StatusCode::BAD_REQUEST,
                        "Telegram channel requires bot_token and chat_id",
                    )
                })?;
            let chat_id = config
                .get("chat_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    api_err(
                        StatusCode::BAD_REQUEST,
                        "Telegram channel requires bot_token and chat_id",
                    )
                })?;
            validate_telegram_bot_token(bot_token)
                .map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;
            validate_telegram_chat_id(chat_id)
                .map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;
        }
        "discord" => {
            let webhook_url = config
                .get("webhook_url")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    api_err(StatusCode::BAD_REQUEST, "Discord channel requires webhook_url")
                })?;

            validate_discord_webhook_url(webhook_url, allow_private_targets)
                .await
                .map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;
        }
        "webhook" => {
            let url = config
                .get("url")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| api_err(StatusCode::BAD_REQUEST, "Webhook channel requires url"))?;

            validate_target_url(url, allow_private_targets)
                .await
                .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
        }
        _ => {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                "channel_type must be 'telegram', 'discord', or 'webhook'",
            ));
        }
    }
    Ok(())
}

pub async fn create_channel(
    State(state): State<AppState>,
    auth_user: AuthUser,
    Json(payload): Json<CreateChannelPayload>,
) -> ApiResult<(StatusCode, Json<SingleChannelResponse>)> {
    require_verified_email(&state, &auth_user)?;

    let name = payload.name.trim().to_string();
    if name.is_empty() {
        return Err(api_err(StatusCode::BAD_REQUEST, "Channel name is required"));
    }

    let channel_type = payload.channel_type.trim().to_string();
    validate_channel_config(&channel_type, &payload.config, state.config.allow_private_targets)
        .await?;

    let id = Uuid::new_v4().to_string();
    let config_json = serde_json::to_string(&payload.config)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, format!("Invalid config JSON: {e}")))?;
    let enabled = if payload.enabled.unwrap_or(true) {
        1i64
    } else {
        0i64
    };
    let created_at = now_utc_rfc3339();

    sqlx::query(
        "INSERT INTO notification_channels (id, user_id, name, channel_type, config_json, enabled, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&auth_user.id)
    .bind(&name)
    .bind(&channel_type)
    .bind(&config_json)
    .bind(enabled)
    .bind(&created_at)
    .execute(&state.pool)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let row: NotificationChannelRow =
        sqlx::query_as("SELECT * FROM notification_channels WHERE id = ?")
            .bind(&id)
            .fetch_one(&state.pool)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok((
        StatusCode::CREATED,
        Json(SingleChannelResponse {
            channel: ChannelDto::from(&row),
        }),
    ))
}

pub async fn update_channel(
    State(state): State<AppState>,
    auth_user: AuthUser,
    Path(id): Path<String>,
    Json(payload): Json<UpdateChannelPayload>,
) -> ApiResult<Json<SingleChannelResponse>> {
    let existing: NotificationChannelRow =
        sqlx::query_as("SELECT * FROM notification_channels WHERE id = ? AND user_id = ?")
            .bind(&id)
            .bind(&auth_user.id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
            .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "Channel not found"))?;

    let name = match payload.name {
        Some(n) => {
            let trimmed = n.trim().to_string();
            if trimmed.is_empty() {
                return Err(api_err(StatusCode::BAD_REQUEST, "Channel name cannot be empty"));
            }
            trimmed
        }
        None => existing.name.clone(),
    };

    let mut merged_map = match serde_json::from_str::<Value>(&existing.config_json) {
        Ok(Value::Object(map)) => map,
        _ => serde_json::Map::new(),
    };

    if let Some(incoming) = payload.config {
        let incoming_map = incoming.as_object().ok_or_else(|| {
            api_err(StatusCode::BAD_REQUEST, "Channel config must be a JSON object")
        })?;
        for (k, v) in incoming_map {
            let is_secret = matches!(k.as_str(), "bot_token" | "webhook_url" | "secret");
            if is_secret {
                if let Some(s) = v.as_str() {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        merged_map.insert(k.clone(), Value::String(trimmed.to_string()));
                    }
                }
            } else {
                merged_map.insert(k.clone(), v.clone());
            }
        }
    }

    let merged_config = Value::Object(merged_map);
    validate_channel_config(
        &existing.channel_type,
        &merged_config,
        state.config.allow_private_targets,
    )
    .await?;

    let config_json = serde_json::to_string(&merged_config)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, format!("Invalid config JSON: {e}")))?;
    let enabled = match payload.enabled {
        Some(flag) => if flag { 1i64 } else { 0i64 },
        None => existing.enabled,
    };

    sqlx::query(
        "UPDATE notification_channels SET name = ?, config_json = ?, enabled = ? WHERE id = ? AND user_id = ?",
    )
    .bind(&name)
    .bind(&config_json)
    .bind(enabled)
    .bind(&id)
    .bind(&auth_user.id)
    .execute(&state.pool)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let updated: NotificationChannelRow =
        sqlx::query_as("SELECT * FROM notification_channels WHERE id = ? AND user_id = ?")
            .bind(&id)
            .bind(&auth_user.id)
            .fetch_one(&state.pool)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Json(SingleChannelResponse {
        channel: ChannelDto::from(&updated),
    }))
}

pub async fn delete_channel(
    State(state): State<AppState>,
    auth_user: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let res = sqlx::query("DELETE FROM notification_channels WHERE id = ? AND user_id = ?")
        .bind(&id)
        .bind(&auth_user.id)
        .execute(&state.pool)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    if res.rows_affected() == 0 {
        return Err(api_err(StatusCode::NOT_FOUND, "Channel not found"));
    }

    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn test_channel(
    State(state): State<AppState>,
    auth_user: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Json<TestChannelResponse>> {
    if !state.channel_test_limiter.check(&auth_user.id).await {
        return Err(api_err(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many test alerts; please wait a moment",
        ));
    }

    let row: NotificationChannelRow =
        sqlx::query_as("SELECT * FROM notification_channels WHERE id = ? AND user_id = ?")
            .bind(&id)
            .bind(&auth_user.id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
            .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "Channel not found"))?;

    let event = AlertEvent::Test {
        channel_name: row.name.clone(),
    };
    send_channel_alert(
        &row,
        &event,
        &state.config.app_name,
        state.config.allow_private_targets,
    )
    .await
    .map_err(|e| api_err(StatusCode::BAD_GATEWAY, format!("Alert delivery failed: {e}")))?;

    Ok(Json(TestChannelResponse {
        ok: true,
        delivered: true,
    }))
}
