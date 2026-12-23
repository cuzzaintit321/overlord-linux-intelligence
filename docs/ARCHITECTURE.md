# Architecture Overview

OVERLORD Linux Intelligence is a single-host, read-only Linux observability service backed by FastAPI, `psutil`, SQLite (WAL mode), and a static vanilla JavaScript dashboard.

## System Topology

```mermaid
flowchart LR
    Browser["Operator Browser"] -->|"HTTPS / SSH Tunnel / Loopback"| Security["SecurityHeadersMiddleware & Origin/Rate Guards"]
    Security -->|"Static UI (/ , /static/*)"| Static["Static Dashboard (index.html, app.js, styles.css)"]
    Security -->|"REST API (/api/*) & /healthz"| API["FastAPI Handlers (app/main.py)"]
    Security -->|"WebSocket (/ws, header or first-frame auth)"| WS["WebSocket Broadcaster (CLIENTS)"]
    API --> Telemetry["Telemetry Collector (app/telemetry.py)"]
    Collector["Background Async Collector"] -->|"Every OVERLORD_COLLECT_INTERVAL s"| Telemetry
    Collector -->|"Evaluate thresholds"| Rules["Alert Rule Engine"]
    Collector -->|"Push live samples"| WS
    Telemetry -->|"CPU, RAM, Disk, Net, Procs"| Kernel["Linux Kernel /proc & psutil"]
    Telemetry -->|"Read-only CLI (shutil.which)"| CLI["systemctl & docker ps (Optional)"]
    API --> DB[("SQLite WAL DB (overlord.db)")]
    Rules --> DB
```

## Module Responsibilities

- [`app/main.py`](../app/main.py): FastAPI application lifecycle (`lifespan`), background collector loop, SQLite connection context manager (`con()`), retention pruning, HTTP route handlers, and WebSocket authentication/broadcast loop.
- [`app/security.py`](../app/security.py): `SecurityHeadersMiddleware`, `SlidingWindowRateLimiter`, `Origin` / `Sec-Fetch-Site` CSRF/CSWSH enforcement, loopback verification, placeholder token detection, and constant-time token comparison.
- [`app/telemetry.py`](../app/telemetry.py): Host telemetry sampling (`collect_telemetry`), process/disk/network queries, read-only `systemctl` and `docker` subprocess wrappers with sanitized errors and bounded output, and threshold heuristic diagnostics (`evaluate_diagnostics`).
- [`app/static/`](../app/static/): Static dashboard assets (`index.html`, `styles.css`, `app.js`, `favicon.svg`) built without inline scripts, inline styles, or `innerHTML`.

## Data Persistence (SQLite)

Database tables created during `initialize()` with `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=NORMAL`, `PRAGMA busy_timeout=5000`, and `PRAGMA foreign_keys=ON`:

| Table | Purpose | Retention Cap |
| --- | --- | --- |
| `events` | Rule trigger alerts, rule configuration audit events, snapshot creation events | Latest `5,000` rows |
| `rules` | Threshold alert rules (`cpu`, `memory`, `disk`, `swap`), operator, threshold, cooldown | Max `200` rules |
| `snapshots` | Point-in-time JSON metadata snapshots (telemetry, disks, network, containers) | Latest `500` rows |
| `notes` | Reserved operator notes schema exported via `/api/export` | Unbounded (read/export) |

In-memory sample ring buffer `SAMPLES` holds up to `120` recent telemetry points for fast chart hydration on page load.

## Security Boundaries

1. **Authentication**:
   - Protected `/api/*` endpoints accept `x-overlord-token` or `Authorization: Bearer <token>`.
   - Placeholder values such as `REPLACE_WITH_RANDOM_TOKEN` fail closed with HTTP `503`.
   - When `OVERLORD_TOKEN` is unset, only loopback peers (`127.0.0.1`, `::1`, `localhost`) are accepted unless `OVERLORD_ALLOW_UNAUTHENTICATED_REMOTE=1` is explicitly enabled.
   - WebSocket `/ws` rejects query-string tokens (`?token=...`) to avoid credential leakage into logs and supports handshake headers or a 5-second first-frame `{"type": "auth", "token": "..."}` exchange.
2. **CSRF & CSWSH Prevention**:
   - State-changing HTTP requests (`POST`, `DELETE`) and `/ws` handshakes validate `Origin` against the request `Host` (and optional `OVERLORD_ALLOWED_ORIGINS`) and block `Sec-Fetch-Site: cross-site` unless allowlisted.
3. **Rate Limiting**:
   - Auth failures are throttled per peer IP (`OVERLORD_AUTH_MAX_FAILURES` per `OVERLORD_RATE_WINDOW_SECONDS`), returning HTTP `429` with `Retry-After`.
   - Mutating operations and `/api/export` are throttled via `OVERLORD_RATE_LIMIT_PER_MIN`.
4. **Host-Native vs Containerized Deployment**:
   - Running natively on the monitored Linux host exposes full host processes, partitions, `systemctl` units, and `docker` CLI inventory (subject to user permissions).
   - Running via `docker compose` isolates the container (`read_only: true`, `cap_drop: ALL`, `no-new-privileges:true`, UID `10001`), meaning host `systemd` and host Docker CLI are intentionally inaccessible.
