# ◈ OVERLORD — Linux Infrastructure Intelligence

[![Regression tests](https://github.com/cuzzaintit321/overlord-linux-intelligence/actions/workflows/tests.yml/badge.svg)](https://github.com/cuzzaintit321/overlord-linux-intelligence/actions/workflows/tests.yml)

![OVERLORD Linux Intelligence cover](assets/overlord-cover.png)

A runnable, local-first Linux observability control center built with FastAPI, `psutil`, SQLite (WAL), WebSockets, and vanilla JavaScript. **Version 1** includes live CPU and RAM charts, process inspection, read-only systemd and Docker inventory views, disk and network inspection, local threshold alert rules, an event timeline, point-in-time metadata snapshots, a REST API, and JSON export. Responsive dark UI with no Node.js build step required.

## Run on Fedora or Ubuntu (recommended: host-native)

```bash
git clone https://github.com/cuzzaintit321/overlord-linux-intelligence.git
cd overlord-linux-intelligence
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export OVERLORD_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
uvicorn app.main:app --host 127.0.0.1 --port 8282 --no-server-header
```

Open `http://127.0.0.1:8282`, click **Token**, and paste your token if configured. Interactive API documentation is available at `http://127.0.0.1:8282/docs`. The browser stores the token only in the current tab's `sessionStorage` and authenticates the WebSocket via first-frame JSON auth rather than URL query parameters.

To access a remote Linux host safely from your workstation, use an SSH tunnel:

```bash
ssh -L 8282:127.0.0.1:8282 user@your-linux-host
```

Then open `http://127.0.0.1:8282` locally.

## Docker (isolated-container telemetry)

```bash
cp .env.example .env
python3 -c 'import secrets; print(secrets.token_urlsafe(32))'  # paste into .env
# Edit .env and replace REPLACE_WITH_RANDOM_TOKEN
docker compose up -d --build
```

The container runs as non-root user `overlord` (`UID 10001`) with a `read_only` root filesystem, `cap_drop: [ALL]`, `no-new-privileges:true`, a `/tmp` `tmpfs` mount, resource limits, and a built-in `/healthz` healthcheck.

**Important:** In default Docker mode, CPU/memory/process views report the container's namespace/cgroup view, and host `systemd` / Docker CLI introspection are unavailable. Run natively on the monitored host for full host-level telemetry. This project deliberately does **not** mount `/var/run/docker.sock` or use privileged mode.

## Configuration

See [`.env.example`](.env.example) for all supported environment variables:

| Variable | Default | Description |
| --- | --- | --- |
| `OVERLORD_TOKEN` | `""` (unset) | Shared operator token for `/api/*` and `/ws`. Required in Docker Compose; placeholder values fail closed (`503`). |
| `OVERLORD_DB` | `./data/overlord.db` (or `/srv/overlord/data/overlord.db` in Docker) | SQLite database path (WAL mode). |
| `OVERLORD_COLLECT_INTERVAL` | `2` | Background telemetry sampling interval in seconds (`1`–`60`). |
| `OVERLORD_LOG_LEVEL` | `INFO` | Python logging verbosity (`DEBUG`, `INFO`, `WARNING`, `ERROR`). |
| `OVERLORD_ALLOWED_ORIGINS` | `""` | Comma-separated extra `http(s)://host[:port]` origins permitted behind a reverse proxy. |
| `OVERLORD_AUTH_MAX_FAILURES` | `20` | Failed auth attempts per peer IP within window before HTTP `429`. |
| `OVERLORD_RATE_WINDOW_SECONDS` | `60` | Sliding window duration (seconds) for auth failure throttling. |
| `OVERLORD_RATE_LIMIT_PER_MIN` | `60` | Per-IP rate limit per minute on mutating routes and `/api/export`. |
| `OVERLORD_ALLOW_UNAUTHENTICATED_REMOTE` | `0` | Keep `0`; blocks non-loopback requests when `OVERLORD_TOKEN` is unset. |

## Safe by Design

- **Strictly read-only host posture**: No shell command execution endpoint, process kill endpoint, Docker mutation, service restart, firewall editing, or automated remediation.
- **Alert-only rules**: Rules record warning events in SQLite when local CPU, RAM, swap, or root disk utilization crosses thresholds, throttled by configurable cooldowns.
- **Hardened browser & API defaults**: Strict Content Security Policy (`script-src 'self'`, `style-src 'self'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Origin` / `Sec-Fetch-Site` enforcement on mutations and WebSockets, and `Cache-Control: no-store` on API responses.
- **Network boundary**: Bind on loopback (`127.0.0.1`) or front with an authenticated HTTPS reverse proxy, VPN, or SSH tunnel.
- **Metadata snapshots**: Snapshots record inventory metadata JSON (`telemetry`, `disks`, `network`, `containers`), **not** filesystem backups or restore points.

## API & WebSocket Reference

- `GET /healthz` — Unauthenticated liveness/readiness check (`{"status": "ok"}`, `503` if DB unreachable or placeholder token configured).
- `GET /api/status` — Current host telemetry, buffered history (up to 120 samples), and `token_required` flag.
- `GET /api/processes` — Top 120 processes sorted by memory usage.
- `GET /api/disks` — Mounted partition usage statistics.
- `GET /api/network` — Network interfaces, IPv4/IPv6 addresses, and link status.
- `GET /api/services` — Read-only `systemctl` service unit list (when available).
- `GET /api/containers` — Read-only `docker ps -a` inventory (when available).
- `GET /api/diagnostics` — Local threshold heuristic findings.
- `GET /api/events?limit=80` — Recent operational and alert events (max 300).
- `GET /api/rules`, `POST /api/rules`, `DELETE /api/rules/{id}` — Manage threshold alert rules.
- `GET /api/snapshots`, `POST /api/snapshots`, `GET /api/snapshots/{id}` — Manage inventory metadata snapshots.
- `GET /api/export` — Export stored `events`, `rules`, `snapshots`, and `notes` JSON.
- `WS /ws` — Real-time telemetry stream; authenticates via `x-overlord-token` / `Authorization: Bearer` header or first-frame `{"type": "auth", "token": "..."}` JSON message (query-string tokens are rejected).

Authenticate API calls with `x-overlord-token: <token>` or `Authorization: Bearer <token>`.

## Testing & Verification

```bash
pip install -r requirements-dev.txt
ruff check .
bandit -r app -ll
pip-audit -r requirements.txt
pytest -v
```

## Documentation

- [Architecture & Data Flow](docs/ARCHITECTURE.md)
- [Security Policy](SECURITY.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)

## License

MIT. See [LICENSE](LICENSE).

## Commercial Licensing

Existing MIT-licensed material remains available under the MIT license, including commercial use. Separately designated original proprietary material requires prior written authorization and agreed licensing fees for commercial use, redistribution, resale or white-label licensing, except as permitted by law or GitHub terms.

For pricing and licensing inquiries, visit [jasonpauledwards.com](https://jasonpauledwards.com/). See [LICENSE](LICENSE) for applicable terms.

## Automated Validation

[CI workflow](https://github.com/cuzzaintit321/overlord-linux-intelligence/actions/workflows/tests.yml): Runs Ruff lint, Bandit security scan, `pip-audit` dependency check, pytest suite, Docker Compose configuration validation, Docker image build, and non-root container `/healthz` smoke test.
