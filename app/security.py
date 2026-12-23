"""Security helpers, CSRF/Origin checks, rate limiting, and HTTP response headers."""

from __future__ import annotations

import ipaddress
import os
import secrets
import threading
import time
from collections import defaultdict, deque
from collections.abc import Mapping
from urllib.parse import urlsplit

from fastapi import HTTPException, Request, Response
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

PLACEHOLDER_TOKENS = frozenset({
    'REPLACE_WITH_RANDOM_TOKEN',
    'changeme',
    'your-token-here',
})

LOOPBACK_HOSTS = frozenset({
    '127.0.0.1',
    '::1',
    'localhost',
    'testclient',
})

STRICT_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self' ws: wss:; "
    "font-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'; "
    "form-action 'self'"
)

DOCS_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "img-src 'self' data: https://fastapi.tiangolo.com; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'"
)


def parse_allowed_origins(raw: str | None = None) -> frozenset[str]:
    """Parse a comma-separated allowlist of origins into normalized scheme://netloc values."""
    value = raw if raw is not None else os.environ.get('OVERLORD_ALLOWED_ORIGINS', '')
    origins: set[str] = set()
    for entry in value.split(','):
        cleaned = entry.strip().rstrip('/')
        if not cleaned:
            continue
        parsed = urlsplit(cleaned)
        if parsed.scheme in {'http', 'https'} and parsed.netloc:
            origins.add(f'{parsed.scheme.lower()}://{parsed.netloc.lower()}')
    return frozenset(origins)


def normalize_ip(raw_host: str | None) -> str:
    """Normalize client IP strings, unwrapping IPv4-mapped IPv6 addresses."""
    if not raw_host:
        return ''
    host = raw_host.strip()
    if host == 'testclient' or host == 'localhost':
        return host
    try:
        addr = ipaddress.ip_address(host)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            return str(addr.ipv4_mapped)
        return str(addr)
    except ValueError:
        return host


def is_loopback_host(raw_host: str | None) -> bool:
    """Return True if the peer host represents loopback or ASGI in-process TestClient."""
    host = normalize_ip(raw_host)
    if host in LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def get_client_ip(request: Request) -> str:
    """Return the normalized peer IP address from the ASGI socket connection."""
    return normalize_ip(request.client.host if request.client else None) or 'unknown'


def is_placeholder_token(token: str) -> bool:
    """Return True if the configured token matches an unsafe template placeholder."""
    return token.strip() in PLACEHOLDER_TOKENS


def extract_request_token(
    x_overlord_token: str | None,
    authorization: str | None,
) -> str:
    """Extract an operator token from x-overlord-token or Authorization Bearer header."""
    if x_overlord_token:
        return x_overlord_token.strip()
    if authorization:
        scheme, _, creds = authorization.partition(' ')
        if scheme.lower() == 'bearer' and creds.strip():
            return creds.strip()
    return ''


def verify_token_value(candidate: str, expected: str) -> bool:
    """Constant-time token comparison using UTF-8 bytes."""
    return secrets.compare_digest(candidate.encode('utf-8'), expected.encode('utf-8'))


def is_origin_allowed(
    headers: Mapping[str, str],
    allowed_origins: frozenset[str] | None = None,
) -> bool:
    """Validate Origin and Sec-Fetch-Site headers against Host and allowed origins."""
    allowed = allowed_origins if allowed_origins is not None else parse_allowed_origins()
    origin = headers.get('origin')
    if origin:
        parsed = urlsplit(origin.strip())
        if parsed.scheme.lower() not in {'http', 'https'} or not parsed.netloc:
            return False
        normalized_origin = f'{parsed.scheme.lower()}://{parsed.netloc.lower()}'
        host_header = headers.get('host', '').strip().lower()
        host_matches = bool(
            host_header
            and normalized_origin in {f'http://{host_header}', f'https://{host_header}'}
        )
        if not host_matches and normalized_origin not in allowed:
            return False

    sec_fetch_site = headers.get('sec-fetch-site', '').strip().lower()
    if sec_fetch_site == 'cross-site':
        if origin:
            parsed = urlsplit(origin.strip())
            normalized_origin = f'{parsed.scheme.lower()}://{parsed.netloc.lower()}'
            return normalized_origin in allowed
        return False
    return True


def enforce_same_origin(request: Request) -> None:
    """Raise HTTP 403 when a state-changing request fails Origin/Sec-Fetch-Site checks."""
    if not is_origin_allowed(request.headers):
        raise HTTPException(status_code=403, detail='Cross-origin request rejected')


class SlidingWindowRateLimiter:
    """Thread-safe bounded sliding-window rate limiter keyed by client identifier."""

    def __init__(self, max_requests: int, window_seconds: int, max_keys: int = 10000) -> None:
        self.max_requests = max(1, max_requests)
        self.window_seconds = max(1, window_seconds)
        self.max_keys = max(100, max_keys)
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _prune_key(self, bucket: deque[float], cutoff: float) -> None:
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

    def _evict_if_needed(self) -> None:
        if len(self._buckets) >= self.max_keys:
            oldest_key = next(iter(self._buckets), None)
            if oldest_key is not None:
                self._buckets.pop(oldest_key, None)

    def check_limited(self, key: str) -> int:
        """Return Retry-After seconds (>0) if key is currently rate-limited, else 0."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._buckets.get(key)
            if not bucket:
                return 0
            self._prune_key(bucket, cutoff)
            if not bucket:
                self._buckets.pop(key, None)
                return 0
            if len(bucket) >= self.max_requests:
                retry_after = int(max(1.0, (bucket[0] + self.window_seconds) - now))
                return retry_after
            return 0

    def record(self, key: str) -> int:
        """Record an event for key and return Retry-After (>0) if limit is now exceeded."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            if key not in self._buckets:
                self._evict_if_needed()
            bucket = self._buckets[key]
            self._prune_key(bucket, cutoff)
            if len(bucket) >= self.max_requests:
                return int(max(1.0, (bucket[0] + self.window_seconds) - now))
            bucket.append(now)
            return 0

    def reset(self, key: str | None = None) -> None:
        """Clear recorded events for one key or all keys."""
        with self._lock:
            if key is None:
                self._buckets.clear()
            else:
                self._buckets.pop(key, None)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach defensive HTTP security headers and API cache controls to every response."""

    async def dispatch(
        self,
        request: Request,
        call_next: RequestResponseEndpoint,
    ) -> Response:
        response = await call_next(request)
        path = request.url.path
        csp = DOCS_CSP if path in {'/docs', '/redoc'} else STRICT_CSP

        response.headers['Content-Security-Policy'] = csp
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['Referrer-Policy'] = 'no-referrer'
        response.headers['Permissions-Policy'] = (
            'camera=(), microphone=(), geolocation=(), payment=(), usb=()'
        )
        response.headers['Cross-Origin-Opener-Policy'] = 'same-origin'
        response.headers['Cross-Origin-Resource-Policy'] = 'same-origin'

        if path.startswith('/api/') or path == '/healthz':
            response.headers['Cache-Control'] = 'no-store, max-age=0'
            response.headers['Pragma'] = 'no-cache'

        return response
