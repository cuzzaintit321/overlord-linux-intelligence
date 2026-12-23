"""OVERLORD Linux Intelligence FastAPI application and SQLite persistence layer."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import socket
import sqlite3
import time
from collections import deque
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path
from typing import Any

import psutil
from fastapi import FastAPI, Header, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi import Path as ApiPath
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

from app.security import (
    SecurityHeadersMiddleware,
    SlidingWindowRateLimiter,
    enforce_same_origin,
    extract_request_token,
    get_client_ip,
    is_loopback_host,
    is_origin_allowed,
    is_placeholder_token,
    normalize_ip,
    verify_token_value,
)
from app.telemetry import (
    collect_telemetry,
    evaluate_diagnostics,
    list_disks,
    list_network_interfaces,
    list_processes,
    query_docker_containers,
    query_systemd_services,
    utc_stamp,
)

LOG_LEVEL = os.environ.get('OVERLORD_LOG_LEVEL', 'INFO').upper()
logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format='%(asctime)s %(levelname)s %(name)s: %(message)s',
)
logger = logging.getLogger('overlord.app')

ROOT = Path(__file__).resolve().parent
DB = Path(os.environ.get('OVERLORD_DB', str(ROOT.parent / 'data' / 'overlord.db')))
TOKEN = os.environ.get('OVERLORD_TOKEN', '').strip()
HOSTNAME = socket.gethostname()
CLIENTS: set[WebSocket] = set()
SAMPLES: deque[dict[str, Any]] = deque(maxlen=120)

MAX_RULES = 200
MAX_EVENTS = 5000
MAX_SNAPSHOTS = 500
MAX_WS_CLIENTS = 50
MAX_WS_MESSAGE_BYTES = 4096
WS_AUTH_TIMEOUT_SECONDS = 5.0

OPERATOR_MAP = {
    '>': lambda a, b: a > b,
    '>=': lambda a, b: a >= b,
    '<': lambda a, b: a < b,
    '<=': lambda a, b: a <= b,
}

AUTH_LIMITER = SlidingWindowRateLimiter(
    max_requests=int(os.environ.get('OVERLORD_AUTH_MAX_FAILURES', '20')),
    window_seconds=int(os.environ.get('OVERLORD_RATE_WINDOW_SECONDS', '60')),
)
MUTATION_LIMITER = SlidingWindowRateLimiter(
    max_requests=int(os.environ.get('OVERLORD_RATE_LIMIT_PER_MIN', '60')),
    window_seconds=60,
)


def _collect_interval_seconds() -> float:
    raw = os.environ.get('OVERLORD_COLLECT_INTERVAL', '2')
    try:
        return max(1.0, min(60.0, float(raw)))
    except ValueError:
        return 2.0


def _allow_unauthenticated_remote() -> bool:
    return os.environ.get('OVERLORD_ALLOW_UNAUTHENTICATED_REMOTE', '0') == '1'


@contextmanager
def con() -> Iterator[sqlite3.Connection]:
    """Yield a managed SQLite connection that always commits/rolls back and closes."""
    DB.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB, timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute('PRAGMA busy_timeout=5000')
        conn.execute('PRAGMA foreign_keys=ON')
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def initialize() -> None:
    """Create database schema, enable WAL mode, and seed default alert rules."""
    with con() as conn:
        conn.execute('PRAGMA journal_mode=WAL')
        conn.execute('PRAGMA synchronous=NORMAL')
        conn.executescript(
            '''
            CREATE TABLE IF NOT EXISTS events(
                id INTEGER PRIMARY KEY,
                at TEXT NOT NULL,
                kind TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                details TEXT NOT NULL DEFAULT '{}'
            );
            CREATE TABLE IF NOT EXISTS rules(
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                metric TEXT NOT NULL,
                operator TEXT NOT NULL,
                threshold REAL NOT NULL,
                cooldown INTEGER NOT NULL DEFAULT 300,
                enabled INTEGER NOT NULL DEFAULT 1,
                last_trigger REAL NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS notes(
                id INTEGER PRIMARY KEY,
                at TEXT NOT NULL,
                body TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS snapshots(
                id INTEGER PRIMARY KEY,
                at TEXT NOT NULL,
                data TEXT NOT NULL
            );
            '''
        )
        row = conn.execute('SELECT COUNT(*) FROM rules').fetchone()
        if row and row[0] == 0:
            sql = (
                'INSERT INTO rules(name, metric, operator, threshold, cooldown) '
                'VALUES(?, ?, ?, ?, ?)'
            )
            conn.executemany(
                sql,
                [
                    ('High CPU', 'cpu', '>', 90, 300),
                    ('Memory pressure', 'memory', '>', 90, 300),
                    ('Low disk capacity', 'disk', '>', 90, 300),
                ],
            )


def stamp() -> str:
    """Return current UTC ISO timestamp."""
    return utc_stamp()


def _prune_table(conn: sqlite3.Connection, table_name: str, keep: int) -> None:
    """Prune historical rows beyond retention limit for bounded tables."""
    if table_name == 'events':
        conn.execute(
            'DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT ?)',
            (keep,),
        )
    elif table_name == 'snapshots':
        conn.execute(
            'DELETE FROM snapshots WHERE id NOT IN '
            '(SELECT id FROM snapshots ORDER BY id DESC LIMIT ?)',
            (keep,),
        )


def log(kind: str, severity: str, title: str, details: dict[str, Any] | None = None) -> None:
    """Persist an operational or rule event in SQLite with bounded retention."""
    with con() as conn:
        conn.execute(
            'INSERT INTO events(at, kind, severity, title, details) VALUES(?, ?, ?, ?, ?)',
            (stamp(), kind, severity, title, json.dumps(details or {})),
        )
        _prune_table(conn, 'events', MAX_EVENTS)


def telemetry() -> dict[str, Any]:
    """Collect current host telemetry."""
    return collect_telemetry(HOSTNAME)


def inspect_rules(sample: dict[str, Any]) -> None:
    """Evaluate enabled alert rules against a telemetry sample and log triggered events."""
    now = time.time()
    triggered = False
    with con() as conn:
        enabled_rules = conn.execute('SELECT * FROM rules WHERE enabled=1').fetchall()
        for rule in enabled_rules:
            current = sample.get(rule['metric'])
            if current is None:
                continue
            comparator = OPERATOR_MAP.get(rule['operator'])
            if comparator is None:
                continue
            cooldown_elapsed = (now - rule['last_trigger']) >= rule['cooldown']
            if comparator(current, rule['threshold']) and cooldown_elapsed:
                conn.execute('UPDATE rules SET last_trigger=? WHERE id=?', (now, rule['id']))
                conn.execute(
                    'INSERT INTO events(at, kind, severity, title, details) VALUES(?, ?, ?, ?, ?)',
                    (
                        stamp(),
                        'rule',
                        'warning',
                        rule['name'],
                        json.dumps(
                            {
                                'metric': rule['metric'],
                                'value': current,
                                'threshold': rule['threshold'],
                            }
                        ),
                    ),
                )
                triggered = True
        if triggered:
            _prune_table(conn, 'events', MAX_EVENTS)


async def collector() -> None:
    """Periodically sample telemetry, evaluate alert rules, and push updates to WebSockets."""
    interval = _collect_interval_seconds()
    while True:
        try:
            sample = await asyncio.to_thread(telemetry)
            SAMPLES.append(sample)
            await asyncio.to_thread(inspect_rules, sample)
            payload = {'type': 'telemetry', 'data': sample}
            for ws in list(CLIENTS):
                try:
                    await ws.send_json(payload)
                except (WebSocketDisconnect, RuntimeError, OSError):
                    CLIENTS.discard(ws)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception('Telemetry collector iteration failed')
        await asyncio.sleep(interval)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Initialize SQLite schema, prime CPU counters, run collector, and shut down cleanly."""
    initialize()
    active_token = (TOKEN or '').strip()
    if is_placeholder_token(active_token):
        logger.error('OVERLORD_TOKEN is set to an unsafe placeholder value; API access is locked')
    elif not active_token:
        logger.warning('OVERLORD_TOKEN is unset; non-loopback requests will be rejected')

    psutil.cpu_percent(interval=None, percpu=True)
    task = asyncio.create_task(collector())
    try:
        yield
    finally:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        for ws in list(CLIENTS):
            try:
                await ws.close(code=1001)
            except (RuntimeError, OSError):
                pass
            CLIENTS.discard(ws)


app = FastAPI(
    title='OVERLORD Linux Intelligence',
    version='1.0.0',
    lifespan=lifespan,
)
app.add_middleware(SecurityHeadersMiddleware)
app.mount('/static', StaticFiles(directory=ROOT / 'static'), name='static')


@app.exception_handler(Exception)
async def unhandled_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
    """Return a generic 500 JSON payload without exposing internal tracebacks."""
    logger.exception('Unhandled application error: %s', exc)
    return JSONResponse(status_code=500, content={'detail': 'Internal server error'})


def auth(x_overlord_token: str | None = Header(default=None)) -> None:
    """Validate token when OVERLORD_TOKEN is configured (helper for direct callers)."""
    active_token = (TOKEN or '').strip()
    if not active_token:
        return
    if is_placeholder_token(active_token):
        raise HTTPException(status_code=503, detail='Authentication token misconfigured')
    if not verify_token_value((x_overlord_token or '').strip(), active_token):
        raise HTTPException(status_code=401, detail='Invalid token')


def authorize_http(
    request: Request,
    x_overlord_token: str | None = None,
    authorization: str | None = None,
    *,
    mutate: bool = False,
) -> None:
    """Enforce authentication, brute-force rate limiting, loopback guard, and Origin checks."""
    client_ip = get_client_ip(request)
    active_token = (TOKEN or '').strip()

    if mutate:
        enforce_same_origin(request)

    if active_token:
        if is_placeholder_token(active_token):
            raise HTTPException(status_code=503, detail='Authentication token misconfigured')
        retry_after = AUTH_LIMITER.check_limited(client_ip)
        if retry_after > 0:
            raise HTTPException(
                status_code=429,
                detail='Too many authentication attempts',
                headers={'Retry-After': str(retry_after)},
            )
        candidate = extract_request_token(x_overlord_token, authorization)
        if not candidate or not verify_token_value(candidate, active_token):
            AUTH_LIMITER.record(client_ip)
            raise HTTPException(status_code=401, detail='Invalid token')
        AUTH_LIMITER.reset(client_ip)
    elif not _allow_unauthenticated_remote() and not is_loopback_host(client_ip):
        raise HTTPException(
            status_code=401,
            detail='OVERLORD_TOKEN is required for non-loopback requests',
        )

    if mutate:
        retry_after = MUTATION_LIMITER.record(client_ip)
        if retry_after > 0:
            raise HTTPException(
                status_code=429,
                detail='Rate limit exceeded',
                headers={'Retry-After': str(retry_after)},
            )


def rows(query: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    """Execute a read-only SQL query and return a list of row dicts."""
    with con() as conn:
        return [dict(r) for r in conn.execute(query, params).fetchall()]


def _safe_json_loads(raw: str) -> Any:
    try:
        return json.loads(raw)
    except ValueError:
        return {}


@app.get('/healthz')
def healthz() -> JSONResponse:
    """Unauthenticated liveness/readiness check verifying database connectivity."""
    try:
        with con() as conn:
            conn.execute('SELECT 1').fetchone()
    except sqlite3.Error as exc:
        logger.error('Healthcheck database probe failed: %s', exc)
        return JSONResponse(status_code=503, content={'status': 'degraded'})

    if is_placeholder_token((TOKEN or '').strip()):
        return JSONResponse(status_code=503, content={'status': 'misconfigured'})
    return JSONResponse(status_code=200, content={'status': 'ok'})


@app.get('/')
def index() -> FileResponse:
    """Serve the primary dashboard HTML page."""
    return FileResponse(ROOT / 'static' / 'index.html')


@app.get('/api/status')
def status(
    request: Request,
    x: str | None = Header(None, alias='x-overlord-token'),
    authorization: str | None = Header(None),
) -> dict[str, Any]:
    """Return current telemetry, recent sample history, and token requirement flag."""
    authorize_http(request, x, authorization)
    return {
        'telemetry': telemetry(),
        'history': list(SAMPLES),
        'token_required': bool((TOKEN or '').strip()),
    }


@app.get('/api/processes')
def processes(
    request: Request,
    x: str | None = Header(None, alias='x-overlord-token'),
    authorization: str | None = Header(None),
) -> list[dict[str, Any]]:
    """Return top running processes sorted by memory usage."""
    authorize_http(request, x, authorization)
    return list_processes()


@app.get('/api/disks')
def disks(
    request: Request,
    x: str | None = Header(None, alias='x-overlord-token'),
    authorization: str | None = Header(None),
) -> list[dict[str, Any]]:
    """Return mounted filesystem disk usage."""
    authorize_http(request, x, authorization)
    return list_disks()


@app.get('/api/network')
def network(
    request: Request,
    x: str | None = Header(None, alias='x-overlord-token'),
    authorization: str | None = Header(None),
) -> list[dict[str, Any]]:
    """Return local network interface addresses and link status."""
    authorize_http(request, x, authorization)
    return list_network_interfaces()


@app.get('/api/services')
def services(
    request: Request,
    x: str | None = Header(None, alias='x-overlord-token'),
    authorization: str | None = Header(None),
) -> dict[str, Any]:
    """Return read-only systemd service unit inventory."""
    authorize_http(request, x, authorization)
    return query_systemd_services()


@app.get('/api/containers')
def containers(
    request: Request,
    x: str | None = Header(None, alias='x-overlord-token'),
    authorization: str | None = Header(None),
) -> dict[str, Any]:
    """Return read-only Docker container inventory."""
    authorize_http(request, x, authorization)
    return query_docker_containers()


@app.get('/api/events')
def events(
    request: Request,
    limit: int = 80,
    x: str | None = Header(None, alias='x-overlord-token'),
    authorization: str | None = Header(None),
) -> list[dict[str, Any]]:
    """Return recent alert and configuration events."""
    authorize_http(request, x, authorization)
    clamped_limit = max(1, min(limit, 300))
    return rows('SELECT * FROM events ORDER BY id DESC LIMIT ?', (clamped_limit,))


@app.get('/api/rules')
def rules(
    request: Request,
    x: str | None = Header(None, alias='x-overlord-token'),
    authorization: str | None = Header(None),
) -> list[dict[str, Any]]:
    """Return configured threshold alert rules."""
    authorize_http(request, x, authorization)
    return rows('SELECT * FROM rules ORDER BY id DESC')


class Rule(BaseModel):
    """Schema for creating a threshold alert rule."""

    name: str = Field(min_length=2, max_length=120)
    metric: str
    operator: str
    threshold: float = Field(ge=0, le=100)
    cooldown: int = Field(default=300, ge=30, le=86400)
    enabled: bool = True

    @field_validator('name')
    @classmethod
    def validate_name(cls, value: str) -> str:
        """Trim surrounding whitespace and reject blank names."""
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError('Rule name must contain at least 2 non-whitespace characters')
        return cleaned


@app.post('/api/rules')
def add_rule(
    rule: Rule,
    request: Request,
    x: str | None = Header(None, alias='x-overlord-token'),
    authorization: str | None = Header(None),
) -> dict[str, int | None]:
    """Create a new local threshold alert rule."""
    authorize_http(request, x, authorization, mutate=True)
    if rule.metric not in ('cpu', 'memory', 'disk', 'swap') or rule.operator not in (
        '>',
        '>=',
        '<',
        '<=',
    ):
        raise HTTPException(status_code=400, detail='Invalid metric or operator')

    with con() as conn:
        count_row = conn.execute('SELECT COUNT(*) FROM rules').fetchone()
        if count_row and count_row[0] >= MAX_RULES:
            raise HTTPException(status_code=409, detail='Maximum alert rule limit reached')
        insert_sql = (
            'INSERT INTO rules(name, metric, operator, threshold, cooldown, enabled) '
            'VALUES(?, ?, ?, ?, ?, ?)'
        )
        rid = conn.execute(
            insert_sql,
            (
                rule.name,
                rule.metric,
                rule.operator,
                rule.threshold,
                rule.cooldown,
                int(rule.enabled),
            ),
        ).lastrowid
    log('config', 'info', 'Automation created', {'rule_id': rid})
    return {'id': rid}


@app.delete('/api/rules/{rid}')
def delete_rule(
    request: Request,
    rid: int = ApiPath(ge=1),
    x: str | None = Header(None, alias='x-overlord-token'),
    authorization: str | None = Header(None),
) -> dict[str, bool]:
    """Delete an alert rule by ID."""
    authorize_http(request, x, authorization, mutate=True)
    with con() as conn:
        deleted = conn.execute('DELETE FROM rules WHERE id=?', (rid,)).rowcount
        if not deleted:
            raise HTTPException(status_code=404, detail='Not found')
    log('config', 'info', 'Automation removed', {'rule_id': rid})
    return {'ok': True}


@app.post('/api/snapshots')
def snapshot(
    request: Request,
    x: str | None = Header(None, alias='x-overlord-token'),
    authorization: str | None = Header(None),
) -> dict[str, int | None]:
    """Capture and store a point-in-time system metadata snapshot."""
    authorize_http(request, x, authorization, mutate=True)
    data = {
        'telemetry': telemetry(),
        'disks': list_disks(),
        'network': list_network_interfaces(),
        'containers': query_docker_containers(),
    }
    with con() as conn:
        sid = conn.execute(
            'INSERT INTO snapshots(at, data) VALUES(?, ?)',
            (stamp(), json.dumps(data)),
        ).lastrowid
        _prune_table(conn, 'snapshots', MAX_SNAPSHOTS)
    log('snapshot', 'info', 'System inventory snapshot saved', {'id': sid})
    return {'id': sid}


@app.get('/api/snapshots')
def snapshots(
    request: Request,
    x: str | None = Header(None, alias='x-overlord-token'),
    authorization: str | None = Header(None),
) -> list[dict[str, Any]]:
    """List saved system metadata snapshots."""
    authorize_http(request, x, authorization)
    return rows('SELECT id, at FROM snapshots ORDER BY id DESC LIMIT 50')


@app.get('/api/snapshots/{sid}')
def snapshot_detail(
    request: Request,
    sid: int = ApiPath(ge=1),
    x: str | None = Header(None, alias='x-overlord-token'),
    authorization: str | None = Header(None),
) -> dict[str, Any]:
    """Return full JSON details for a single saved snapshot."""
    authorize_http(request, x, authorization)
    found = rows('SELECT id, at, data FROM snapshots WHERE id=?', (sid,))
    if not found:
        raise HTTPException(status_code=404, detail='Not found')
    return {
        'id': found[0]['id'],
        'at': found[0]['at'],
        'data': _safe_json_loads(found[0]['data']),
    }


@app.get('/api/export')
def export(
    request: Request,
    x: str | None = Header(None, alias='x-overlord-token'),
    authorization: str | None = Header(None),
) -> dict[str, list[dict[str, Any]]]:
    """Export all stored events, rules, snapshots, and notes as JSON."""
    authorize_http(request, x, authorization)
    client_ip = get_client_ip(request)
    retry_after = MUTATION_LIMITER.record(client_ip)
    if retry_after > 0:
        raise HTTPException(
            status_code=429,
            detail='Rate limit exceeded',
            headers={'Retry-After': str(retry_after)},
        )

    return {
        'events': rows('SELECT id, at, kind, severity, title, details FROM events ORDER BY id ASC'),
        'rules': rows(
            'SELECT id, name, metric, operator, threshold, cooldown, enabled, last_trigger '
            'FROM rules ORDER BY id ASC'
        ),
        'snapshots': rows('SELECT id, at, data FROM snapshots ORDER BY id ASC'),
        'notes': rows('SELECT id, at, body FROM notes ORDER BY id ASC'),
    }


@app.get('/api/diagnostics')
def diagnostics(
    request: Request,
    x: str | None = Header(None, alias='x-overlord-token'),
    authorization: str | None = Header(None),
) -> dict[str, Any]:
    """Run local threshold heuristic diagnostics against current telemetry."""
    authorize_http(request, x, authorization)
    return evaluate_diagnostics(telemetry())


async def _authenticate_websocket(ws: WebSocket, active_token: str, client_ip: str) -> bool:
    """Authenticate WebSocket via handshake header or bounded first-frame JSON auth."""
    if is_placeholder_token(active_token):
        await ws.close(code=1008)
        return False

    if not active_token:
        if not _allow_unauthenticated_remote() and not is_loopback_host(client_ip):
            await ws.close(code=1008)
            return False
        await ws.accept()
        return True

    retry_after = AUTH_LIMITER.check_limited(client_ip)
    if retry_after > 0:
        await ws.close(code=1008)
        return False

    header_token = extract_request_token(
        ws.headers.get('x-overlord-token'),
        ws.headers.get('authorization'),
    )
    if header_token:
        if verify_token_value(header_token, active_token):
            AUTH_LIMITER.reset(client_ip)
            await ws.accept()
            return True
        AUTH_LIMITER.record(client_ip)
        await ws.close(code=1008)
        return False

    await ws.accept()
    try:
        raw_frame = await asyncio.wait_for(ws.receive_text(), timeout=WS_AUTH_TIMEOUT_SECONDS)
    except (TimeoutError, WebSocketDisconnect, RuntimeError):
        AUTH_LIMITER.record(client_ip)
        try:
            await ws.close(code=1008)
        except RuntimeError:
            pass
        return False

    if len(raw_frame.encode('utf-8')) > MAX_WS_MESSAGE_BYTES:
        AUTH_LIMITER.record(client_ip)
        await ws.close(code=1009)
        return False

    try:
        payload = json.loads(raw_frame)
    except ValueError:
        AUTH_LIMITER.record(client_ip)
        await ws.close(code=1008)
        return False

    candidate = payload.get('token') if isinstance(payload, dict) else None
    if (
        not isinstance(payload, dict)
        or payload.get('type') != 'auth'
        or not isinstance(candidate, str)
        or not verify_token_value(candidate.strip(), active_token)
    ):
        AUTH_LIMITER.record(client_ip)
        await ws.close(code=1008)
        return False

    AUTH_LIMITER.reset(client_ip)
    await ws.send_json({'type': 'auth_ok'})
    return True


@app.websocket('/ws')
async def ws_endpoint(ws: WebSocket) -> None:
    """Stream real-time telemetry updates to authenticated, same-origin WebSocket clients."""
    if not is_origin_allowed(ws.headers):
        await ws.close(code=1008)
        return

    if 'token' in ws.query_params:
        # Reject query-string tokens to avoid leaking credentials into URL logs/history.
        await ws.close(code=1008)
        return

    if len(CLIENTS) >= MAX_WS_CLIENTS:
        await ws.close(code=1013)
        return

    client_ip = normalize_ip(ws.client.host if ws.client else None) or 'unknown'
    active_token = (TOKEN or '').strip()

    if not await _authenticate_websocket(ws, active_token, client_ip):
        return

    CLIENTS.add(ws)
    try:
        while True:
            message = await ws.receive_text()
            if len(message.encode('utf-8')) > MAX_WS_MESSAGE_BYTES:
                await ws.close(code=1009)
                break
    except WebSocketDisconnect:
        pass
    finally:
        CLIENTS.discard(ws)
