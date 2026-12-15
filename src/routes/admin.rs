use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

use crate::models::{AdminStatsDto, AdminUserItemDto};
use crate::routes::{api_err, ApiResult};
use crate::security::AdminUser;
use crate::AppState;

#[derive(FromRow)]
struct AdminUserQueryRow {
    id: String,
    email: String,
    plan: String,
    is_admin: i64,
    is_disabled: i64,
    monitor_count: i64,
    created_at: String,
}

impl From<AdminUserQueryRow> for AdminUserItemDto {
    fn from(r: AdminUserQueryRow) -> Self {
        Self {
            id: r.id,
            email: r.email,
            plan: r.plan,
            is_admin: r.is_admin != 0,
            is_disabled: r.is_disabled != 0,
            monitor_count: r.monitor_count,
            created_at: r.created_at,
        }
    }
}

#[derive(Serialize)]
pub struct AdminUsersListResponse {
    pub users: Vec<AdminUserItemDto>,
    pub stats: AdminStatsDto,
}

#[derive(Serialize)]
pub struct AdminUserSingleResponse {
    pub user: AdminUserItemDto,
}

#[derive(Deserialize)]
pub struct UpdateAdminUserPayload {
    pub plan: Option<String>,
    pub is_disabled: Option<bool>,
    pub is_admin: Option<bool>,
}

async fn fetch_admin_user_item(
    state: &AppState,
    user_id: &str,
) -> Result<Option<AdminUserItemDto>, sqlx::Error> {
    let row: Option<AdminUserQueryRow> = sqlx::query_as(
        "SELECT u.id, u.email, u.plan, u.is_admin, u.is_disabled, \
                COUNT(m.id) AS monitor_count, u.created_at \
         FROM users u \
         LEFT JOIN monitors m ON m.user_id = u.id \
         WHERE u.id = ? \
         GROUP BY u.id",
    )
    .bind(user_id)
    .fetch_optional(&state.pool)
    .await?;

    Ok(row.map(AdminUserItemDto::from))
}

pub async fn list_users(
    State(state): State<AppState>,
    _admin: AdminUser,
) -> ApiResult<Json<AdminUsersListResponse>> {
    let rows: Vec<AdminUserQueryRow> = sqlx::query_as(
        "SELECT u.id, u.email, u.plan, u.is_admin, u.is_disabled, \
                COUNT(m.id) AS monitor_count, u.created_at \
         FROM users u \
         LEFT JOIN monitors m ON m.user_id = u.id \
         GROUP BY u.id \
         ORDER BY u.created_at ASC",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let users: Vec<AdminUserItemDto> = rows.into_iter().map(AdminUserItemDto::from).collect();
    let total_users = users.len() as i64;
    let pro_users = users.iter().filter(|u| u.plan == "pro").count() as i64;
    let disabled_users = users.iter().filter(|u| u.is_disabled).count() as i64;
    let total_monitors = users.iter().map(|u| u.monitor_count).sum();

    Ok(Json(AdminUsersListResponse {
        users,
        stats: AdminStatsDto {
            total_users,
            pro_users,
            disabled_users,
            total_monitors,
        },
    }))
}

pub async fn update_user(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<String>,
    Json(payload): Json<UpdateAdminUserPayload>,
) -> ApiResult<Json<AdminUserSingleResponse>> {
    if let Some(ref plan) = payload.plan {
        let trimmed = plan.trim();
        if trimmed != "free" && trimmed != "pro" {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                "plan must be 'free' or 'pro'",
            ));
        }
    }

    if id == admin.id && payload.is_disabled == Some(true) {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "Cannot disable your own admin account",
        ));
    }

    if id == admin.id && payload.is_admin == Some(false) {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "Cannot remove your own admin role",
        ));
    }

    let existing = fetch_admin_user_item(&state, &id)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
        .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "User not found"))?;

    let new_plan = payload
        .plan
        .as_deref()
        .map(str::trim)
        .unwrap_or(&existing.plan)
        .to_string();
    let new_is_admin: i64 = if payload.is_admin.unwrap_or(existing.is_admin) {
        1
    } else {
        0
    };
    let new_is_disabled: i64 = if payload.is_disabled.unwrap_or(existing.is_disabled) {
        1
    } else {
        0
    };

    sqlx::query("UPDATE users SET plan = ?, is_admin = ?, is_disabled = ? WHERE id = ?")
        .bind(&new_plan)
        .bind(new_is_admin)
        .bind(new_is_disabled)
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    if new_is_disabled != 0 {
        let _ = sqlx::query("DELETE FROM sessions WHERE user_id = ?")
            .bind(&id)
            .execute(&state.pool)
            .await;
    }

    let updated = fetch_admin_user_item(&state, &id)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
        .ok_or_else(|| api_err(StatusCode::NOT_FOUND, "User not found"))?;

    Ok(Json(AdminUserSingleResponse { user: updated }))
}

pub async fn delete_user(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    if id == admin.id {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "Cannot delete your own account",
        ));
    }

    let res = sqlx::query("DELETE FROM users WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    if res.rows_affected() == 0 {
        return Err(api_err(StatusCode::NOT_FOUND, "User not found"));
    }

    Ok(Json(serde_json::json!({ "ok": true })))
}
