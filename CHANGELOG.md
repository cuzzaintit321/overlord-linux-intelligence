# Changelog

All notable changes to this project are documented in this file.

## Unreleased — Production Hardening

### Added
- `app/security.py`: Added `SecurityHeadersMiddleware` (strict CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, and `Cache-Control: no-store` on `/api/*` and `/healthz`).
- `app/security.py`: Added `SlidingWindowRateLimiter` for failed authentication throttling (`429 Too Many Requests`) and mutation rate limiting, plus `Origin` / `Sec-Fetch-Site` validation for HTTP mutations and WebSocket handshakes.
- `app/telemetry.py`: Extracted host telemetry collection, process/disk/network inspection, read-only `systemctl`/`docker` wrappers, and heuristic diagnostics.
- `app/main.py`: Added unauthenticated `GET /healthz` database/configuration readiness probe, `Authorization: Bearer` header support, placeholder token fail-closed rejection (`503`), loopback enforcement when `OVERLORD_TOKEN` is unset, bounded SQLite retention pruning, and graceful WebSocket shutdown.
- `app/static/`: Extracted external `styles.css`, `app.js`, and `favicon.svg`; added skip link, `<nav>` landmark, screen-reader labels, `aria-live` announcements, and `:focus-visible` outlines.
- `Dockerfile` & `docker-compose.yml`: Hardened runtime with non-root user `overlord` (`UID 10001`), `HEALTHCHECK`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `tmpfs`, resource limits, and `.dockerignore`.
- Added `pyproject.toml`, `requirements-dev.txt`, `SECURITY.md`, `CONTRIBUTING.md`, `docs/ARCHITECTURE.md`, and expanded `.env.example`.
- Expanded `tests/` to 14 automated tests covering healthcheck, CSP/security headers, authentication, rate limiting, CSRF/Origin checks, WebSocket handshake/first-frame auth, alert rule cooldowns, CLI error sanitization, and SQLite WAL lifecycle.

### Changed
- Fixed SQLite connection lifecycle in `app.main.con()` to close connections deterministically on context exit and configure WAL mode once during `initialize()`.
- Fixed double `psutil.cpu_percent()` sampling jitter so total CPU is computed from the same single per-core sample window.
- Replaced WebSocket query-string authentication (`?token=...`) with header or first-frame JSON auth (`{"type": "auth", "token": "..."}`) and eliminated all `innerHTML` usage in the dashboard frontend.
- Replaced string-concatenated table export SQL with static query literals and sanitized CLI subprocess error strings.
- Updated `.github/workflows/tests.yml` with `ruff`, `bandit -ll`, `pip-audit`, `pytest`, Compose validation, and container runtime smoke verification.

## Initial Release (`1.0.0`)

- FastAPI backend with SQLite persistence (`events`, `rules`, `snapshots`, `notes`), `psutil` host telemetry, read-only `systemctl` and `docker` inventory views, threshold alert rules, and WebSocket live stream.
- Single-page dark dashboard with Mission Control, Process X-Ray, Docker Fleet, System Services, Storage & Network, Automation Rules, Event Timeline, Time Machine, and Heuristic Diagnostics views.
- MIT License and Docker Compose configuration.
