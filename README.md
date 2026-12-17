# PulseRust

Self-hostable uptime, TLS expiry, CSS web-change, and cron heartbeat monitoring built with Rust, Axum, and SQLite WAL.

## Features

- **HTTP + X.509 TLS Monitoring:** Status code checks, keyword assertions, confirmation retries (to eliminate transient false positives), and real leaf TLS certificate expiry countdowns via `rustls`.
- **Web-Change Monitoring:** Extracts text by CSS selector (or full `<body>`), hashes normalized content with SHA-256, and stores before/after diffs.
- **Heartbeat / Cron Watchdog:** Dead-man's-switch ping endpoint (`POST /api/heartbeat/:token`) for scheduled jobs and backups.
- **Notifications:** Telegram, Discord, and HMAC-SHA256 signed Webhooks with retry backoff.
- **Public Status Pages:** Shareable `/status/:slug` pages with 90-day daily uptime bars, overall uptime percentage, and incident timeline.
- **Multi-User & Admin Panel:** Argon2id password hashing, signed `HttpOnly` cookies, `pr_...` Bearer API keys, plan quotas, and built-in Admin user management.
- **SSRF Protection:** Blocks loopback, RFC1918 private networks, link-local/cloud metadata (`169.254.169.254`), and non-HTTP(S) schemes.

## Hosted vs. Self-Hosted Limits

| Mode | Monitors | Min Interval | Retention |
|---|---|---|---|
| Hosted Free (`plan = free`) | 5 | 60s | 7 days raw |
| Hosted Pro (`plan = pro`) | 100 | 30s | 30 days raw + 90d rollups |
| Self-Hosted (`SELF_HOSTED_UNLIMITED=true`) | 10,000+ (Unlimited) | 10s | Configurable (`RAW_RETENTION_DAYS`) |

## Quick Start (Docker Compose)

`docker-compose.yml` enables `SELF_HOSTED_UNLIMITED=true` by default so self-hosted deployments have no SaaS quota caps:

```bash
git clone https://github.com/KhangLama/pulserust.git
cd pulserust
# Edit APP_SECRET and APP_URL in docker-compose.yml or .env
docker compose up -d --build
```

Then open `http://localhost:8080` (Landing page at `/`, workspace at `/app`, sign-in at `/login`, sign-up at `/signup`).

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `PORT` | `8080` | HTTP listen port |
| `DATABASE_URL` | `sqlite://./data/pulserust.db?mode=rwc` | SQLite database URL (WAL mode enabled automatically) |
| `APP_NAME` | `PulseRust` | Product name rendered in UI and `/health` |
| `APP_URL` | `http://localhost:8080` | Public base URL (enables `Secure` cookies when `https://`) |
| `APP_SECRET` | dev fallback (change in prod!) | Secret used to sign session cookies |
| `ALLOW_REGISTRATION` | `true` | Allow public account registration |
| `SELF_HOSTED_UNLIMITED` | `false` (`true` in `docker-compose.yml`) | Bypass Free/Pro quotas (`10,000` monitors, `10s` min interval) |
| `ADMIN_EMAILS` | empty | Comma-separated emails auto-promoted to Admin on startup/signup |
| `CONTACT_URL` | `mailto:lamminhkhang123a@gmail.com?...` | Link used by the "Contact to Upgrade" button on the landing page |
| `REPO_URL` | `https://github.com/KhangLama/pulserust` | Repository URL linked from the landing page |
| `MAX_CONCURRENT_CHECKS` | `64` | Max concurrent monitor probes |
| `RAW_RETENTION_DAYS` | `7` | Raw check log retention days |

## License

MIT — see [LICENSE](LICENSE).
