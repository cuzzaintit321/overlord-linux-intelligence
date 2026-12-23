# Security Policy

## Supported Versions

| Version | Status |
| --- | --- |
| `1.0.x` (`main`) | Supported for security updates |

## Reporting a Vulnerability

Please do **not** report security vulnerabilities through public GitHub issues.

If you discover a security vulnerability in OVERLORD Linux Intelligence:

1. Contact the maintainer privately via the security contact listed at [jasonpauledwards.com](https://jasonpauledwards.com/) or via GitHub Private Vulnerability Reporting if enabled on the repository.
2. Provide a clear description of the issue, affected component or endpoint, steps to reproduce, and any suggested remediation.
3. Allow reasonable time for triage and remediation before public disclosure.

## Security Architecture & Deployment Guidance

OVERLORD is designed as a **read-only local-first monitoring control center**:

- **No remote command execution or service mutation**: The application exposes zero shell execution, process termination, package management, or service restart endpoints.
- **No privileged container mode**: The Compose stack enforces `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, non-root UID `10001`, memory/CPU/PID limits, and never mounts `/var/run/docker.sock`.
- **Operator authentication**:
  - Set a high-entropy `OVERLORD_TOKEN` (`python3 -c 'import secrets; print(secrets.token_urlsafe(32))'`).
  - Template placeholders such as `REPLACE_WITH_RANDOM_TOKEN` fail closed with HTTP `503`.
  - When `OVERLORD_TOKEN` is unset, requests from non-loopback peer addresses are rejected with HTTP `401` unless `OVERLORD_ALLOW_UNAUTHENTICATED_REMOTE=1` is explicitly configured.
  - WebSocket connections authenticate via `x-overlord-token` / `Authorization: Bearer` headers or a first-frame JSON payload (`{"type": "auth", "token": "..."}`); query-string tokens (`?token=...`) are rejected to prevent URL credential leakage.
- **Browser & CSRF defenses**:
  - Strict Content Security Policy (`script-src 'self'`, `style-src 'self'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` on API responses.
  - Pure DOM node construction in `app/static/app.js` without `innerHTML` or inline event handlers.
  - `Origin` and `Sec-Fetch-Site` enforcement on state-changing HTTP endpoints and WebSocket handshakes.
  - Sliding-window rate limiting on repeated authentication failures and mutating requests.
- **Network exposure**:
  - Bind to loopback (`127.0.0.1`) or place behind an authenticated HTTPS reverse proxy / SSH tunnel / VPN. Do not expose directly to the public internet without TLS termination.
