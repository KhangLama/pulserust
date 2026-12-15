-- PulseRust SQLite WAL Schema

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    plan TEXT NOT NULL DEFAULT 'free' CHECK (plan IN ('free', 'pro')),
    api_key_hash TEXT,
    api_key_prefix TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_users_api_key_hash ON users(api_key_hash);

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS monitors (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    monitor_type TEXT NOT NULL CHECK (monitor_type IN ('http', 'web_change', 'heartbeat')),
    url TEXT,
    method TEXT NOT NULL DEFAULT 'GET',
    headers_json TEXT NOT NULL DEFAULT '{}',
    expected_status INTEGER NOT NULL DEFAULT 200,
    keyword TEXT,
    keyword_invert INTEGER NOT NULL DEFAULT 0,
    css_selector TEXT,
    last_content_hash TEXT,
    last_content_snippet TEXT,
    heartbeat_token TEXT UNIQUE,
    interval_secs INTEGER NOT NULL DEFAULT 60,
    timeout_ms INTEGER NOT NULL DEFAULT 10000,
    confirm_retries INTEGER NOT NULL DEFAULT 2,
    check_ssl INTEGER NOT NULL DEFAULT 1,
    ssl_warn_days INTEGER NOT NULL DEFAULT 14,
    ssl_days_remaining INTEGER,
    ssl_expires_at TEXT,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'up', 'down', 'paused')),
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    last_checked_at TEXT,
    last_latency_ms INTEGER,
    next_check_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_monitors_user_id ON monitors(user_id);
CREATE INDEX IF NOT EXISTS idx_monitors_due ON monitors(status, next_check_at);

CREATE TABLE IF NOT EXISTS check_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    monitor_id TEXT NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
    status_code INTEGER,
    is_up INTEGER NOT NULL CHECK (is_up IN (0, 1)),
    latency_ms INTEGER NOT NULL,
    error_message TEXT,
    checked_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_check_results_monitor_checked ON check_results(monitor_id, checked_at DESC);

CREATE TABLE IF NOT EXISTS hourly_rollups (
    monitor_id TEXT NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
    hour_bucket TEXT NOT NULL,
    total_checks INTEGER NOT NULL,
    up_checks INTEGER NOT NULL,
    avg_latency_ms REAL NOT NULL,
    min_latency_ms INTEGER NOT NULL,
    max_latency_ms INTEGER NOT NULL,
    PRIMARY KEY (monitor_id, hour_bucket)
);

CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    monitor_id TEXT NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('downtime', 'ssl_expiry', 'content_change')),
    summary TEXT NOT NULL,
    diff_before TEXT,
    diff_after TEXT,
    started_at TEXT NOT NULL,
    resolved_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_incidents_monitor_started ON incidents(monitor_id, started_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_open_incident ON incidents(monitor_id, kind) WHERE resolved_at IS NULL;

CREATE TABLE IF NOT EXISTS notification_channels (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    channel_type TEXT NOT NULL CHECK (channel_type IN ('telegram', 'discord', 'webhook')),
    config_json TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_channels_user_id ON notification_channels(user_id);

CREATE TABLE IF NOT EXISTS monitor_channels (
    monitor_id TEXT NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
    channel_id TEXT NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
    PRIMARY KEY (monitor_id, channel_id)
);

CREATE TABLE IF NOT EXISTS status_pages (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    slug TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    custom_accent TEXT NOT NULL DEFAULT '#f97316',
    is_public INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_status_pages_user_id ON status_pages(user_id);

CREATE TABLE IF NOT EXISTS status_page_monitors (
    status_page_id TEXT NOT NULL REFERENCES status_pages(id) ON DELETE CASCADE,
    monitor_id TEXT NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
    display_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (status_page_id, monitor_id)
);
