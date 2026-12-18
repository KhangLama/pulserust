use std::collections::HashSet;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use uuid::Uuid;

use crate::models::{now_utc_rfc3339, StatusPageDto, StatusPageRow};
use crate::routes::{api_err, require_verified_email, ApiResult};
use crate::security::AuthUser;
use crate::AppState;

#[derive(Deserialize)]
pub struct CreateStatusPagePayload {
    pub slug: String,
    pub title: String,
    pub description: Option<String>,
    pub custom_accent: Option<String>,
    pub is_public: Option<bool>,
    pub monitor_ids: Option<Vec<String>>,
}

#[derive(Deserialize)]
pub struct UpdateStatusPagePayload {
    pub slug: Option<String>,
    pub title: Option<String>,
    pub description: Option<String>,
    pub custom_accent: Option<String>,
    pub is_public: Option<bool>,
    pub monitor_ids: Option<Vec<String>>,
}

#[derive(Serialize)]
pub struct ListStatusPagesResponse {
    pub status_pages: Vec<StatusPageDto>,
}

#[derive(Serialize)]
pub struct SingleStatusPageResponse {
    pub status_page: StatusPageDto,
}

fn is_valid_slug(slug: &str) -> bool {
    let bytes = slug.as_bytes();
    if bytes.len() < 2 || bytes.len() > 64 {
        return false;
    }
    let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if !is_alnum(bytes[0]) || !is_alnum(bytes[bytes.len() - 1]) {
        return false;
    }
    bytes.iter().all(|&b| is_alnum(b) || b == b'-')
}

fn is_valid_hex_color(color: &str) -> bool {
    let bytes = color.as_bytes();
    bytes.len() == 7 && bytes[0] == b'#' && bytes[1..].iter().all(|b| b.is_ascii_hexdigit())
}

async fn verify_monitor_ownership(
    pool: &SqlitePool,
    user_id: &str,
    monitor_ids: &[String],
) -> Result<Vec<String>, (StatusCode, Json<crate::models::ApiError>)> {
    let mut seen = HashSet::new();
    let mut unique = Vec::new();
    for id in monitor_ids {
        let trimmed = id.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
            unique.push(trimmed.to_string());
        }
    }

    for mon_id in &unique {
        let owned: Option<String> =
            sqlx::query_scalar("SELECT id FROM monitors WHERE id = ? AND user_id = ?")
                .bind(mon_id)
                .bind(user_id)
                .fetch_optional(pool)
                .await
                .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

        if owned.is_none() {
            return Err(api_err(
                StatusCode::NOT_FOUND,
                format!("Monitor '{mon_id}' not found"),
            ));
        }
    }

    Ok(unique)
}

async fn load_status_page_monitors(
    pool: &SqlitePool,
    status_page_id: &str,
) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT monitor_id FROM status_page_monitors WHERE status_page_id = ? ORDER BY display_order ASC",
    )
    .bind(status_page_id)
    .fetch_all(pool)
    .await
}

pub async fn list_status_pages(
    State(state): State<AppState>,
    auth_user: AuthUser,
) -> ApiResult<Json<ListStatusPagesResponse>> {
    let rows: Vec<StatusPageRow> = sqlx::query_as(
        "SELECT * FROM status_pages WHERE user_id = ? ORDER BY created_at DESC",
    )
    .bind(&auth_user.id)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let mut status_pages = Vec::with_capacity(rows.len());
    for row in &rows {
        let monitor_ids = load_status_page_monitors(&state.pool, &row.id)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        status_pages.push(StatusPageDto::from_row(row, monitor_ids));
    }

    Ok(Json(ListStatusPagesResponse { status_pages }))
}

pub async fn create_status_page(
    State(state): State<AppState>,
    auth_user: AuthUser,
    Json(payload): Json<CreateStatusPagePayload>,
) -> ApiResult<(StatusCode, Json<SingleStatusPageResponse>)> {
    require_verified_email(&state, &auth_user)?;

    let slug = payload.slug.trim().to_string();
    if !is_valid_slug(&slug) {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "Slug must be 2-64 chars of lowercase letters, digits, or hyphens, starting and ending with a letter or digit",
        ));
    }

    let title = payload.title.trim().to_string();
    if title.is_empty() {
        return Err(api_err(StatusCode::BAD_REQUEST, "Title is required"));
    }

    let custom_accent = payload
        .custom_accent
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("#f97316")
        .to_string();
    if !is_valid_hex_color(&custom_accent) {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "custom_accent must be a hex color like #f97316",
        ));
    }

    let existing: Option<String> = sqlx::query_scalar("SELECT id FROM status_pages WHERE slug = ?")
        .bind(&slug)
        .fetch_optional(&state.pool)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if existing.is_some() {
        return Err(api_err(StatusCode::CONFLICT, "Status page slug is already taken"));
    }

    let monitor_ids = match payload.monitor_ids {
        Some(ref ids) => verify_monitor_ownership(&state.pool, &auth_user.id, ids).await?,
        None => Vec::new(),
    };

    let id = Uuid::new_v4().to_string();
    let description = payload.description.unwrap_or_default();
    let is_public = if payload.is_public.unwrap_or(true) {
        1i64
    } else {
        0i64
    };
    let created_at = now_utc_rfc3339();

    let insert_res = sqlx::query(
        "INSERT INTO status_pages (id, user_id, slug, title, description, custom_accent, is_public, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&auth_user.id)
    .bind(&slug)
    .bind(&title)
    .bind(&description)
    .bind(&custom_accent)
    .bind(is_public)
    .bind(&created_at)
    .execute(&state.pool)
    .await;

    if let Err(e) = insert_res {
        let msg = e.to_string();
        if msg.contains("UNIQUE") {
            return Err(api_err(StatusCode::CONFLICT, "Status page slug is already taken"));
        }
        return Err(api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {msg}")));
    }

    for (idx, mon_id) in monitor_ids.iter().enumerate() {
        sqlx::query(
            "INSERT INTO status_page_monitors (status_page_id, monitor_id, display_order) VALUES (?, ?, ?)",
        )
        .bind(&id)
        .bind(mon_id)
        .bind(idx as i64)
        .execute(&state.pool)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }

    let row: StatusPageRow = sqlx::query_as("SELECT * FROM status_pages WHERE id = ?")
        .bind(&id)
        .fetch_one(&state.pool)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok((
        StatusCode::CREATED,
        Json(SingleStatusPageResponse {
            status_page: StatusPageDto::from_row(&row, monitor_ids),
        }),
    ))
}

pub async fn update_status_page(
    State(state): State<AppState>,
    auth_user: AuthUser,
    Path(id): Path<String>,
    Json(payload): Json<UpdateStatusPagePayload>,
) -> ApiResult<Json<SingleStatusPageResponse>> {
    let existing: StatusPageRow =
        sqlx::query_as("SELECT * FROM status_pages WHERE id = ? AND user_id = ?")
            .bind(&id)
            .bind(&auth_user.id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
            .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "Status page not found"))?;

    let slug = match payload.slug {
        Some(s) => {
            let trimmed = s.trim().to_string();
            if !is_valid_slug(&trimmed) {
                return Err(api_err(
                    StatusCode::BAD_REQUEST,
                    "Slug must be 2-64 chars of lowercase letters, digits, or hyphens, starting and ending with a letter or digit",
                ));
            }
            if trimmed != existing.slug {
                let conflict: Option<String> =
                    sqlx::query_scalar("SELECT id FROM status_pages WHERE slug = ? AND id != ?")
                        .bind(&trimmed)
                        .bind(&id)
                        .fetch_optional(&state.pool)
                        .await
                        .map_err(|e| {
                            api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"))
                        })?;
                if conflict.is_some() {
                    return Err(api_err(
                        StatusCode::CONFLICT,
                        "Status page slug is already taken",
                    ));
                }
            }
            trimmed
        }
        None => existing.slug.clone(),
    };

    let title = match payload.title {
        Some(t) => {
            let trimmed = t.trim().to_string();
            if trimmed.is_empty() {
                return Err(api_err(StatusCode::BAD_REQUEST, "Title cannot be empty"));
            }
            trimmed
        }
        None => existing.title.clone(),
    };

    let description = payload.description.unwrap_or(existing.description.clone());
    let custom_accent = match payload.custom_accent {
        Some(c) => {
            let trimmed = c.trim().to_string();
            if !is_valid_hex_color(&trimmed) {
                return Err(api_err(
                    StatusCode::BAD_REQUEST,
                    "custom_accent must be a hex color like #f97316",
                ));
            }
            trimmed
        }
        None => existing.custom_accent.clone(),
    };
    let is_public = payload
        .is_public
        .map(|b| if b { 1i64 } else { 0i64 })
        .unwrap_or(existing.is_public);

    let new_monitor_ids = match payload.monitor_ids {
        Some(ref ids) => Some(verify_monitor_ownership(&state.pool, &auth_user.id, ids).await?),
        None => None,
    };

    sqlx::query(
        "UPDATE status_pages SET slug = ?, title = ?, description = ?, custom_accent = ?, is_public = ? WHERE id = ? AND user_id = ?",
    )
    .bind(&slug)
    .bind(&title)
    .bind(&description)
    .bind(&custom_accent)
    .bind(is_public)
    .bind(&id)
    .bind(&auth_user.id)
    .execute(&state.pool)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    if let Some(ref mon_ids) = new_monitor_ids {
        sqlx::query("DELETE FROM status_page_monitors WHERE status_page_id = ?")
            .bind(&id)
            .execute(&state.pool)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        for (idx, mon_id) in mon_ids.iter().enumerate() {
            sqlx::query(
                "INSERT INTO status_page_monitors (status_page_id, monitor_id, display_order) VALUES (?, ?, ?)",
            )
            .bind(&id)
            .bind(mon_id)
            .bind(idx as i64)
            .execute(&state.pool)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        }
    }

    let row: StatusPageRow = sqlx::query_as("SELECT * FROM status_pages WHERE id = ?")
        .bind(&id)
        .fetch_one(&state.pool)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let monitor_ids = match new_monitor_ids {
        Some(ids) => ids,
        None => load_status_page_monitors(&state.pool, &id)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?,
    };

    Ok(Json(SingleStatusPageResponse {
        status_page: StatusPageDto::from_row(&row, monitor_ids),
    }))
}

pub async fn delete_status_page(
    State(state): State<AppState>,
    auth_user: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let res = sqlx::query("DELETE FROM status_pages WHERE id = ? AND user_id = ?")
        .bind(&id)
        .bind(&auth_user.id)
        .execute(&state.pool)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    if res.rows_affected() == 0 {
        return Err(api_err(StatusCode::NOT_FOUND, "Status page not found"));
    }

    Ok(Json(serde_json::json!({ "ok": true })))
}
