use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use sqlx::{FromRow, QueryBuilder, Sqlite};

pub use crate::models::{ListIncidentsResponse, UserIncidentDto};
use crate::routes::{api_err, ApiResult};
use crate::security::AuthUser;
use crate::AppState;

#[derive(Deserialize)]
pub struct ListIncidentsQuery {
    pub status: Option<String>,
    pub kind: Option<String>,
    pub limit: Option<i64>,
}

#[derive(FromRow)]
struct UserIncidentJoinRow {
    id: String,
    monitor_id: String,
    monitor_name: String,
    monitor_type: String,
    kind: String,
    summary: String,
    diff_before: Option<String>,
    diff_after: Option<String>,
    started_at: String,
    resolved_at: Option<String>,
}

impl From<UserIncidentJoinRow> for UserIncidentDto {
    fn from(r: UserIncidentJoinRow) -> Self {
        Self {
            id: r.id,
            monitor_id: r.monitor_id,
            monitor_name: r.monitor_name,
            monitor_type: r.monitor_type,
            kind: r.kind,
            summary: r.summary,
            diff_before: r.diff_before,
            diff_after: r.diff_after,
            started_at: r.started_at,
            resolved_at: r.resolved_at,
        }
    }
}

pub async fn list_incidents(
    State(state): State<AppState>,
    auth_user: AuthUser,
    Query(query): Query<ListIncidentsQuery>,
) -> ApiResult<Json<ListIncidentsResponse>> {
    let status_filter = match query.status.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("all") => None,
        Some("open") => Some("open"),
        Some("resolved") => Some("resolved"),
        Some(_) => {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                "status must be 'open', 'resolved', or 'all'",
            ));
        }
    };

    let kind_filter = match query.kind.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("all") => None,
        Some("downtime") => Some("downtime"),
        Some("ssl_expiry") => Some("ssl_expiry"),
        Some("content_change") => Some("content_change"),
        Some(_) => {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                "kind must be 'downtime', 'ssl_expiry', 'content_change', or 'all'",
            ));
        }
    };

    let limit = query.limit.unwrap_or(100).clamp(1, 200);

    let mut qb: QueryBuilder<'_, Sqlite> = QueryBuilder::new(
        "SELECT i.id, i.monitor_id, m.name AS monitor_name, m.monitor_type AS monitor_type, \
         i.kind, i.summary, i.diff_before, i.diff_after, i.started_at, i.resolved_at \
         FROM incidents i \
         INNER JOIN monitors m ON m.id = i.monitor_id \
         WHERE m.user_id = ",
    );
    qb.push_bind(&auth_user.id);

    match status_filter {
        Some("open") => {
            qb.push(" AND i.resolved_at IS NULL");
        }
        Some("resolved") => {
            qb.push(" AND i.resolved_at IS NOT NULL");
        }
        _ => {}
    }

    if let Some(kind) = kind_filter {
        qb.push(" AND i.kind = ");
        qb.push_bind(kind);
    }

    qb.push(" ORDER BY i.started_at DESC, i.rowid DESC LIMIT ");
    qb.push_bind(limit);

    let rows: Vec<UserIncidentJoinRow> = qb
        .build_query_as()
        .fetch_all(&state.pool)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let incidents = rows.into_iter().map(UserIncidentDto::from).collect();
    Ok(Json(ListIncidentsResponse { incidents }))
}
