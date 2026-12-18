use std::sync::Arc;
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use sqlx::SqlitePool;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::checker::{run_monitor_check, CheckOutcome};
use crate::models::{
    format_hour_bucket, format_utc_rfc3339, CheckResultRow, MonitorRow, NotificationChannelRow,
    MAX_INTERVAL_SECS,
};
use crate::notifier::{send_channel_alert, AlertEvent};
use crate::security::quotas_for_plan;
use crate::AppState;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentTransitionInput {
    pub current_status: String,
    pub consecutive_failures: i64,
    pub confirm_retries: i64,
    pub has_open_downtime: bool,
    pub has_open_ssl_expiry: bool,
    pub check_ssl: bool,
    pub ssl_warn_days: i64,
    pub ssl_days_remaining: Option<i64>,
    pub last_content_hash: Option<String>,
    pub last_content_snippet: Option<String>,
    pub is_up: bool,
    pub error_message: Option<String>,
    pub new_content_hash: Option<String>,
    pub new_content_snippet: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentTransitionOutput {
    pub new_status: String,
    pub new_consecutive_failures: i64,
    pub open_downtime: bool,
    pub resolve_downtime: bool,
    pub open_ssl_expiry: bool,
    pub resolve_ssl_expiry: bool,
    pub record_content_change: Option<(String, String)>,
    pub update_content_baseline: Option<(String, String)>,
}

pub fn evaluate_incident_transition(input: &IncidentTransitionInput) -> IncidentTransitionOutput {
    let mut open_downtime = false;
    let mut resolve_downtime = false;
    let new_consecutive_failures;
    let new_status;

    if !input.is_up {
        new_consecutive_failures = input.consecutive_failures + 1;
        let threshold = input.confirm_retries.max(1);
        if new_consecutive_failures >= threshold {
            new_status = "down".to_string();
            open_downtime = !input.has_open_downtime;
        } else {
            new_status = input.current_status.clone();
        }
    } else {
        new_consecutive_failures = 0;
        new_status = "up".to_string();
        resolve_downtime = input.has_open_downtime;
    }

    let mut open_ssl_expiry = false;
    let mut resolve_ssl_expiry = false;
    if input.check_ssl {
        if let Some(days) = input.ssl_days_remaining {
            if days <= input.ssl_warn_days {
                open_ssl_expiry = !input.has_open_ssl_expiry;
            } else {
                resolve_ssl_expiry = input.has_open_ssl_expiry;
            }
        }
    }

    let mut record_content_change = None;
    let mut update_content_baseline = None;
    if input.is_up {
        if let Some(ref new_hash) = input.new_content_hash {
            let new_snip = input.new_content_snippet.clone().unwrap_or_default();
            if let Some(ref prev_hash) = input.last_content_hash {
                if new_hash != prev_hash {
                    let prev_snip = input.last_content_snippet.clone().unwrap_or_default();
                    record_content_change = Some((prev_snip, new_snip.clone()));
                    update_content_baseline = Some((new_hash.clone(), new_snip));
                }
            } else {
                update_content_baseline = Some((new_hash.clone(), new_snip));
            }
        }
    }

    IncidentTransitionOutput {
        new_status,
        new_consecutive_failures,
        open_downtime,
        resolve_downtime,
        open_ssl_expiry,
        resolve_ssl_expiry,
        record_content_change,
        update_content_baseline,
    }
}

async fn get_monitor_lock(state: &AppState, monitor_id: &str) -> Arc<Mutex<()>> {
    let mut map = state.monitor_locks.lock().await;
    map.entry(monitor_id.to_string())
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone()
}

pub async fn execute_and_persist_check(
    state: &AppState,
    monitor: &MonitorRow,
) -> Result<(MonitorRow, CheckResultRow), String> {
    let outcome = run_monitor_check(monitor, state.config.allow_private_targets).await;
    persist_check_outcome(state, &monitor.id, outcome, true).await
}

pub async fn persist_check_outcome(
    state: &AppState,
    monitor_id: &str,
    outcome: CheckOutcome,
    advance_next_check: bool,
) -> Result<(MonitorRow, CheckResultRow), String> {
    let lock = get_monitor_lock(state, monitor_id).await;
    let _guard = lock.lock().await;

    let fresh_monitor: MonitorRow = sqlx::query_as("SELECT * FROM monitors WHERE id = ?")
        .bind(monitor_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|e| format!("DB error fetching monitor: {e}"))?
        .ok_or_else(|| "Monitor not found".to_string())?;

    let now_dt = Utc::now();
    let now_str = format_utc_rfc3339(now_dt);

    let has_open_downtime: bool = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM incidents WHERE monitor_id = ? AND kind = 'downtime' AND resolved_at IS NULL",
    )
    .bind(monitor_id)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| format!("DB error checking downtime incident: {e}"))?
        > 0;

    let has_open_ssl_expiry: bool = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM incidents WHERE monitor_id = ? AND kind = 'ssl_expiry' AND resolved_at IS NULL",
    )
    .bind(monitor_id)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| format!("DB error checking ssl incident: {e}"))?
        > 0;

    let transition = evaluate_incident_transition(&IncidentTransitionInput {
        current_status: fresh_monitor.status.clone(),
        consecutive_failures: fresh_monitor.consecutive_failures,
        confirm_retries: fresh_monitor.confirm_retries,
        has_open_downtime,
        has_open_ssl_expiry,
        check_ssl: fresh_monitor.check_ssl != 0,
        ssl_warn_days: fresh_monitor.ssl_warn_days,
        ssl_days_remaining: outcome.ssl_days_remaining,
        last_content_hash: fresh_monitor.last_content_hash.clone(),
        last_content_snippet: fresh_monitor.last_content_snippet.clone(),
        is_up: outcome.is_up,
        error_message: outcome.error_message.clone(),
        new_content_hash: outcome.content_hash.clone(),
        new_content_snippet: outcome.content_snippet.clone(),
    });

    let is_up_int: i64 = if outcome.is_up { 1 } else { 0 };
    let insert_res = sqlx::query(
        "INSERT INTO check_results (monitor_id, status_code, is_up, latency_ms, error_message, checked_at) \
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(monitor_id)
    .bind(outcome.status_code)
    .bind(is_up_int)
    .bind(outcome.latency_ms)
    .bind(&outcome.error_message)
    .bind(&now_str)
    .execute(&state.pool)
    .await
    .map_err(|e| format!("DB error inserting check_result: {e}"))?;

    let check_id = insert_res.last_insert_rowid();
    let check_row = CheckResultRow {
        id: check_id,
        monitor_id: monitor_id.to_string(),
        status_code: outcome.status_code,
        is_up: is_up_int,
        latency_ms: outcome.latency_ms,
        error_message: outcome.error_message.clone(),
        checked_at: now_str.clone(),
    };

    let (new_hash, new_snippet) = match &transition.update_content_baseline {
        Some((h, s)) => (Some(h.clone()), Some(s.clone())),
        None => (
            fresh_monitor.last_content_hash.clone(),
            fresh_monitor.last_content_snippet.clone(),
        ),
    };

    let new_ssl_days = outcome
        .ssl_days_remaining
        .or(fresh_monitor.ssl_days_remaining);
    let new_ssl_expires = outcome
        .ssl_expires_at
        .clone()
        .or(fresh_monitor.ssl_expires_at.clone());

    let final_status = if fresh_monitor.status == "paused" {
        "paused".to_string()
    } else {
        transition.new_status.clone()
    };

    let next_check_at = if advance_next_check {
        Some(format_utc_rfc3339(
            now_dt
                + ChronoDuration::seconds(
                    fresh_monitor.interval_secs.clamp(1, MAX_INTERVAL_SECS),
                ),
        ))
    } else {
        fresh_monitor.next_check_at.clone()
    };

    sqlx::query(
        "UPDATE monitors SET \
            status = ?, \
            consecutive_failures = ?, \
            last_checked_at = ?, \
            last_latency_ms = ?, \
            next_check_at = ?, \
            ssl_days_remaining = ?, \
            ssl_expires_at = ?, \
            last_content_hash = ?, \
            last_content_snippet = ?, \
            updated_at = ? \
         WHERE id = ?",
    )
    .bind(&final_status)
    .bind(transition.new_consecutive_failures)
    .bind(&now_str)
    .bind(outcome.latency_ms)
    .bind(&next_check_at)
    .bind(new_ssl_days)
    .bind(&new_ssl_expires)
    .bind(&new_hash)
    .bind(&new_snippet)
    .bind(&now_str)
    .bind(monitor_id)
    .execute(&state.pool)
    .await
    .map_err(|e| format!("DB error updating monitor: {e}"))?;

    let target_label = fresh_monitor
        .url
        .clone()
        .unwrap_or_else(|| format!("heartbeat:{}", fresh_monitor.name));

    let mut events_to_dispatch: Vec<AlertEvent> = Vec::new();

    if transition.open_downtime {
        let summary = outcome
            .error_message
            .clone()
            .unwrap_or_else(|| "Monitor check failed".to_string());
        let inc_id = Uuid::new_v4().to_string();
        let inserted = sqlx::query(
            "INSERT OR IGNORE INTO incidents (id, monitor_id, kind, summary, started_at) \
             VALUES (?, ?, 'downtime', ?, ?)",
        )
        .bind(&inc_id)
        .bind(monitor_id)
        .bind(&summary)
        .bind(&now_str)
        .execute(&state.pool)
        .await
        .map_err(|e| format!("DB error inserting downtime incident: {e}"))?;

        if inserted.rows_affected() > 0 {
            events_to_dispatch.push(AlertEvent::Down {
                monitor_name: fresh_monitor.name.clone(),
                target: target_label.clone(),
                summary,
            });
        }
    }

    if transition.resolve_downtime {
        let updated = sqlx::query(
            "UPDATE incidents SET resolved_at = ? WHERE monitor_id = ? AND kind = 'downtime' AND resolved_at IS NULL",
        )
        .bind(&now_str)
        .bind(monitor_id)
        .execute(&state.pool)
        .await
        .map_err(|e| format!("DB error resolving downtime incident: {e}"))?;

        if updated.rows_affected() > 0 {
            events_to_dispatch.push(AlertEvent::Recovered {
                monitor_name: fresh_monitor.name.clone(),
                target: target_label.clone(),
                summary: "Monitor recovered and is back UP".to_string(),
            });
        }
    }

    if transition.open_ssl_expiry {
        if let Some(days) = outcome.ssl_days_remaining {
            let summary = format!("SSL certificate expires in {days} day(s)");
            let inc_id = Uuid::new_v4().to_string();
            let inserted = sqlx::query(
                "INSERT OR IGNORE INTO incidents (id, monitor_id, kind, summary, started_at) \
                 VALUES (?, ?, 'ssl_expiry', ?, ?)",
            )
            .bind(&inc_id)
            .bind(monitor_id)
            .bind(&summary)
            .bind(&now_str)
            .execute(&state.pool)
            .await
            .map_err(|e| format!("DB error inserting ssl_expiry incident: {e}"))?;

            if inserted.rows_affected() > 0 {
                events_to_dispatch.push(AlertEvent::SslWarning {
                    monitor_name: fresh_monitor.name.clone(),
                    target: target_label.clone(),
                    days_remaining: days,
                });
            }
        }
    }

    if transition.resolve_ssl_expiry {
        sqlx::query(
            "UPDATE incidents SET resolved_at = ? WHERE monitor_id = ? AND kind = 'ssl_expiry' AND resolved_at IS NULL",
        )
        .bind(&now_str)
        .bind(monitor_id)
        .execute(&state.pool)
        .await
        .map_err(|e| format!("DB error resolving ssl_expiry incident: {e}"))?;
    }

    if let Some((before, after)) = transition.record_content_change {
        let inc_id = Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO incidents (id, monitor_id, kind, summary, diff_before, diff_after, started_at, resolved_at) \
             VALUES (?, ?, 'content_change', 'Page content changed', ?, ?, ?, ?)",
        )
        .bind(&inc_id)
        .bind(monitor_id)
        .bind(&before)
        .bind(&after)
        .bind(&now_str)
        .bind(&now_str)
        .execute(&state.pool)
        .await
        .map_err(|e| format!("DB error inserting content_change incident: {e}"))?;

        events_to_dispatch.push(AlertEvent::ContentChanged {
            monitor_name: fresh_monitor.name.clone(),
            target: target_label,
            before,
            after,
        });
    }

    if !events_to_dispatch.is_empty() {
        dispatch_monitor_alerts(state, monitor_id, events_to_dispatch).await;
    }

    let updated_monitor: MonitorRow = sqlx::query_as("SELECT * FROM monitors WHERE id = ?")
        .bind(monitor_id)
        .fetch_one(&state.pool)
        .await
        .map_err(|e| format!("DB error reloading monitor: {e}"))?;

    Ok((updated_monitor, check_row))
}

async fn dispatch_monitor_alerts(state: &AppState, monitor_id: &str, events: Vec<AlertEvent>) {
    let channels: Vec<NotificationChannelRow> = match sqlx::query_as(
        "SELECT nc.* FROM notification_channels nc \
         INNER JOIN monitor_channels mc ON mc.channel_id = nc.id \
         WHERE mc.monitor_id = ? AND nc.enabled = 1",
    )
    .bind(monitor_id)
    .fetch_all(&state.pool)
    .await
    {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("Failed querying notification channels for {monitor_id}: {e}");
            return;
        }
    };

    if channels.is_empty() {
        return;
    }

    let app_name = state.config.app_name.clone();
    let allow_private = state.config.allow_private_targets;

    for event in events {
        for ch in &channels {
            let ch_clone = ch.clone();
            let ev_clone = event.clone();
            let app = app_name.clone();
            tokio::spawn(async move {
                if let Err(e) = send_channel_alert(&ch_clone, &ev_clone, &app, allow_private).await
                {
                    tracing::warn!("Failed sending alert to channel {}: {e}", ch_clone.id);
                }
            });
        }
    }
}

pub async fn record_heartbeat_ping(state: &AppState, monitor_id: &str) -> Result<String, String> {
    let outcome = CheckOutcome {
        is_up: true,
        status_code: Some(200),
        latency_ms: 0,
        error_message: None,
        ssl_days_remaining: None,
        ssl_expires_at: None,
        content_hash: None,
        content_snippet: None,
    };
    let (updated, check_row) = persist_check_outcome(state, monitor_id, outcome, true).await?;
    let _ = updated;
    Ok(check_row.checked_at)
}

pub fn spawn_scheduler(state: AppState) {
    // 1-second check & heartbeat watchdog scheduler
    let sched_state = state.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        loop {
            ticker.tick().await;
            if let Err(e) = scheduler_tick(&sched_state).await {
                tracing::error!("Scheduler tick error: {e}");
            }
        }
    });

    // 1-hour maintenance worker (idempotent rollup + prune)
    let maint_state = state;
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(3600));
        // Skip immediate first tick or run safely; running on tick is fine since it's idempotent
        loop {
            ticker.tick().await;
            if let Err(e) =
                run_maintenance_once(&maint_state.pool, maint_state.config.raw_retention_days).await
            {
                tracing::error!("Maintenance worker error: {e}");
            }
        }
    });
}

async fn scheduler_tick(state: &AppState) -> Result<(), sqlx::Error> {
    let now_dt = Utc::now();
    let now_str = format_utc_rfc3339(now_dt);

    // 1. Due HTTP / Web-Change monitors (skip disabled users)
    let due_monitors: Vec<MonitorRow> = sqlx::query_as(
        "SELECT m.* FROM monitors m \
         INNER JOIN users u ON u.id = m.user_id \
         WHERE u.is_disabled = 0 \
           AND m.status != 'paused' \
           AND m.monitor_type != 'heartbeat' \
           AND (m.next_check_at IS NULL OR m.next_check_at <= ?)",
    )
    .bind(&now_str)
    .fetch_all(&state.pool)
    .await?;

    for monitor in due_monitors {
        let next_slot = format_utc_rfc3339(
            now_dt + ChronoDuration::seconds(monitor.interval_secs.clamp(1, MAX_INTERVAL_SECS)),
        );
        // Claim check slot immediately so subsequent 1s ticks don't re-dispatch while in flight
        sqlx::query("UPDATE monitors SET next_check_at = ? WHERE id = ?")
            .bind(&next_slot)
            .bind(&monitor.id)
            .execute(&state.pool)
            .await?;

        let sem = state.check_semaphore.clone();
        let st = state.clone();
        tokio::spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return;
            };
            if let Err(e) = execute_and_persist_check(&st, &monitor).await {
                tracing::warn!("Scheduled check error for monitor {}: {e}", monitor.id);
            }
        });
    }

    // 2. Heartbeat watchdog (skip disabled users)
    let missed_heartbeats: Vec<MonitorRow> = sqlx::query_as(
        "SELECT m.* FROM monitors m \
         INNER JOIN users u ON u.id = m.user_id \
         WHERE u.is_disabled = 0 \
           AND m.status != 'paused' \
           AND m.monitor_type = 'heartbeat' \
           AND m.next_check_at IS NOT NULL \
           AND m.next_check_at <= ?",
    )
    .bind(&now_str)
    .fetch_all(&state.pool)
    .await?;

    for hb in missed_heartbeats {
        let next_slot = format_utc_rfc3339(
            now_dt + ChronoDuration::seconds(hb.interval_secs.clamp(1, MAX_INTERVAL_SECS)),
        );
        sqlx::query("UPDATE monitors SET next_check_at = ? WHERE id = ?")
            .bind(&next_slot)
            .bind(&hb.id)
            .execute(&state.pool)
            .await?;

        let st = state.clone();
        tokio::spawn(async move {
            let outcome = CheckOutcome {
                is_up: false,
                status_code: None,
                latency_ms: 0,
                error_message: Some("Missed heartbeat deadline".to_string()),
                ssl_days_remaining: None,
                ssl_expires_at: None,
                content_hash: None,
                content_snippet: None,
            };
            if let Err(e) = persist_check_outcome(&st, &hb.id, outcome, true).await {
                tracing::warn!("Heartbeat watchdog error for monitor {}: {e}", hb.id);
            }
        });
    }

    Ok(())
}

pub async fn run_maintenance_once(
    pool: &SqlitePool,
    raw_retention_days: i64,
) -> Result<(), sqlx::Error> {
    let now = Utc::now();
    let now_str = format_utc_rfc3339(now);

    for plan in ["free", "pro"] {
        let dummy_cfg = crate::config::Config {
            port: 8080,
            database_url: String::new(),
            app_name: String::new(),
            app_url: String::new(),
            app_secret: String::new(),
            allow_registration: true,
            max_concurrent_checks: 64,
            raw_retention_days,
            allow_private_targets: false,
            admin_emails: Vec::new(),
            self_hosted_unlimited: false,
            contact_url: String::new(),
            repo_url: String::new(),
            resend_api_key: None,
            mail_from: String::new(),
            require_email_verification: false,
            google_client_id: None,
            google_client_secret: None,
        };
        let quotas = quotas_for_plan(plan, &dummy_cfg);
        let cutoff_dt = now - ChronoDuration::days(quotas.raw_retention_days);
        let cutoff_hour = format_hour_bucket(cutoff_dt);

        // Step 1: Idempotent rollup for retained hours (>= cutoff_hour)
        sqlx::query(
            "INSERT INTO hourly_rollups (monitor_id, hour_bucket, total_checks, up_checks, avg_latency_ms, min_latency_ms, max_latency_ms) \
             SELECT \
                 cr.monitor_id, \
                 substr(cr.checked_at, 1, 13) || ':00:00Z' AS hour_bucket, \
                 COUNT(*) AS total_checks, \
                 SUM(cr.is_up) AS up_checks, \
                 AVG(CAST(cr.latency_ms AS REAL)) AS avg_latency_ms, \
                 MIN(cr.latency_ms) AS min_latency_ms, \
                 MAX(cr.latency_ms) AS max_latency_ms \
             FROM check_results cr \
             INNER JOIN monitors m ON m.id = cr.monitor_id \
             INNER JOIN users u ON u.id = m.user_id \
             WHERE u.plan = ? AND cr.checked_at >= ? \
             GROUP BY cr.monitor_id, hour_bucket \
             ON CONFLICT(monitor_id, hour_bucket) DO UPDATE SET \
                 total_checks = excluded.total_checks, \
                 up_checks = excluded.up_checks, \
                 avg_latency_ms = excluded.avg_latency_ms, \
                 min_latency_ms = excluded.min_latency_ms, \
                 max_latency_ms = excluded.max_latency_ms",
        )
        .bind(plan)
        .bind(&cutoff_hour)
        .execute(pool)
        .await?;

        // Step 2: Prune raw check_results strictly older than hour-truncated cutoff
        sqlx::query(
            "DELETE FROM check_results \
             WHERE checked_at < ? \
               AND monitor_id IN ( \
                   SELECT m.id FROM monitors m \
                   INNER JOIN users u ON u.id = m.user_id \
                   WHERE u.plan = ? \
               )",
        )
        .bind(&cutoff_hour)
        .bind(plan)
        .execute(pool)
        .await?;
    }

    // Prune expired sessions
    sqlx::query("DELETE FROM sessions WHERE expires_at < ?")
        .bind(&now_str)
        .execute(pool)
        .await?;

    Ok(())
}
