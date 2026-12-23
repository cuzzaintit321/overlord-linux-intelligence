"""Integration and API regression tests for OVERLORD Linux Intelligence."""

from __future__ import annotations

import os
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import main


@pytest.fixture()
def isolated_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    """Provide an isolated TestClient backed by a temporary SQLite DB and clean state."""
    db_file = tmp_path / 'overlord-test.db'
    monkeypatch.setattr(main, 'DB', db_file)
    monkeypatch.setattr(main, 'TOKEN', 'test-secret-token')
    main.SAMPLES.clear()
    main.CLIENTS.clear()
    main.AUTH_LIMITER.reset()
    main.MUTATION_LIMITER.reset()
    with TestClient(main.app) as client:
        yield client
    main.AUTH_LIMITER.reset()
    main.MUTATION_LIMITER.reset()


def test_features() -> None:
    """Preserve original end-to-end feature smoke test contract."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        os.environ['OVERLORD_DB'] = tmp_dir + '/test.db'
        main.DB = main.Path(os.environ['OVERLORD_DB'])
        main.TOKEN = 'test-secret'
        main.AUTH_LIMITER.reset()
        main.MUTATION_LIMITER.reset()
        with TestClient(main.app) as client:
            assert client.get('/api/status').status_code == 401
            headers = {'x-overlord-token': 'test-secret'}
            assert client.get('/api/status', headers=headers).status_code == 200
            assert isinstance(client.get('/api/processes', headers=headers).json(), list)
            assert client.get('/api/diagnostics', headers=headers).status_code == 200
            rule_payload = {
                'name': 'Test threshold',
                'metric': 'cpu',
                'operator': '>',
                'threshold': 80,
            }
            assert client.post('/api/rules', headers=headers, json=rule_payload).status_code == 200
            assert len(client.get('/api/rules', headers=headers).json()) >= 4
            assert client.post('/api/snapshots', headers=headers).status_code == 200
            assert len(client.get('/api/snapshots', headers=headers).json()) == 1
            assert 'events' in client.get('/api/export', headers=headers).json()
            assert client.get('/').status_code == 200


def test_healthz_and_misconfigured_token(
    isolated_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Healthcheck returns 200 without auth and 503 when placeholder token is configured."""
    res = isolated_client.get('/healthz')
    assert res.status_code == 200
    assert res.json() == {'status': 'ok'}
    assert 'no-store' in res.headers.get('cache-control', '')

    monkeypatch.setattr(main, 'TOKEN', 'REPLACE_WITH_RANDOM_TOKEN')
    misconfigured = isolated_client.get('/healthz')
    assert misconfigured.status_code == 503
    assert misconfigured.json() == {'status': 'misconfigured'}


def test_security_headers_and_static_csp_compliance(isolated_client: TestClient) -> None:
    """Verify strict CSP, defensive security headers, and zero inline scripts/styles."""
    headers = {'x-overlord-token': 'test-secret-token'}

    home = isolated_client.get('/')
    assert home.status_code == 200
    assert "script-src 'self'" in home.headers['content-security-policy']
    assert "style-src 'self'" in home.headers['content-security-policy']
    assert "'unsafe-inline'" not in home.headers['content-security-policy']
    assert home.headers['x-content-type-options'] == 'nosniff'
    assert home.headers['x-frame-options'] == 'DENY'
    assert home.headers['referrer-policy'] == 'no-referrer'

    html = home.text
    assert '<script src="/static/app.js"></script>' in html
    assert '<link rel="stylesheet" href="/static/styles.css">' in html
    assert '<link rel="icon" type="image/svg+xml" href="/static/favicon.svg">' in html
    assert 'Skip to main content' in html
    assert '<nav class="nav" id="nav" aria-label="Primary navigation">' in html
    assert 'onclick=' not in html.lower()
    assert ' style="' not in html.lower()

    js_res = isolated_client.get('/static/app.js')
    assert js_res.status_code == 200
    assert 'innerHTML' not in js_res.text
    assert '?token=' not in js_res.text

    css_res = isolated_client.get('/static/styles.css')
    assert css_res.status_code == 200
    assert ':focus-visible' in css_res.text

    icon_res = isolated_client.get('/static/favicon.svg')
    assert icon_res.status_code == 200

    docs_res = isolated_client.get('/docs')
    assert docs_res.status_code == 200
    assert 'cdn.jsdelivr.net' in docs_res.headers['content-security-policy']

    api_res = isolated_client.get('/api/status', headers=headers)
    assert api_res.status_code == 200
    assert 'no-store' in api_res.headers.get('cache-control', '')


def test_all_protected_endpoints_require_auth(isolated_client: TestClient) -> None:
    """Every API route rejects unauthenticated requests when OVERLORD_TOKEN is set."""
    protected_gets = [
        '/api/status',
        '/api/processes',
        '/api/disks',
        '/api/network',
        '/api/services',
        '/api/containers',
        '/api/events',
        '/api/rules',
        '/api/snapshots',
        '/api/snapshots/1',
        '/api/export',
        '/api/diagnostics',
    ]
    for path in protected_gets:
        assert isolated_client.get(path).status_code == 401, path

    assert (
        isolated_client.post(
            '/api/rules',
            json={'name': 'CPU', 'metric': 'cpu', 'operator': '>', 'threshold': 80},
        ).status_code
        == 401
    )
    assert isolated_client.delete('/api/rules/1').status_code == 401
    assert isolated_client.post('/api/snapshots').status_code == 401

    main.AUTH_LIMITER.reset()
    bearer_headers = {'Authorization': 'Bearer test-secret-token'}
    assert isolated_client.get('/api/status', headers=bearer_headers).status_code == 200


def test_rule_validation_crud_and_snapshot_404(isolated_client: TestClient) -> None:
    """Validate rule constraints, CRUD lifecycle, bounds checks, and snapshot inspection."""
    headers = {'x-overlord-token': 'test-secret-token'}

    bad_blank = isolated_client.post(
        '/api/rules',
        headers=headers,
        json={'name': '   ', 'metric': 'cpu', 'operator': '>', 'threshold': 50},
    )
    assert bad_blank.status_code == 422

    bad_metric = isolated_client.post(
        '/api/rules',
        headers=headers,
        json={'name': 'Bad metric', 'metric': 'gpu', 'operator': '>', 'threshold': 50},
    )
    assert bad_metric.status_code == 400

    bad_threshold = isolated_client.post(
        '/api/rules',
        headers=headers,
        json={'name': 'Bad threshold', 'metric': 'cpu', 'operator': '>', 'threshold': 150},
    )
    assert bad_threshold.status_code == 422

    created = isolated_client.post(
        '/api/rules',
        headers=headers,
        json={'name': 'Swap alert', 'metric': 'swap', 'operator': '>=', 'threshold': 75},
    )
    assert created.status_code == 200
    rid = created.json()['id']

    deleted = isolated_client.delete(f'/api/rules/{rid}', headers=headers)
    assert deleted.status_code == 200
    assert isolated_client.delete(f'/api/rules/{rid}', headers=headers).status_code == 404
    assert isolated_client.delete('/api/rules/0', headers=headers).status_code == 422
    assert isolated_client.get('/api/snapshots/9999', headers=headers).status_code == 404
    assert isolated_client.get('/api/snapshots/0', headers=headers).status_code == 422

    snap = isolated_client.post('/api/snapshots', headers=headers)
    assert snap.status_code == 200
    sid = snap.json()['id']
    detail = isolated_client.get(f'/api/snapshots/{sid}', headers=headers)
    assert detail.status_code == 200
    assert 'telemetry' in detail.json()['data']


def test_db_wal_mode_and_connection_closure(isolated_client: TestClient) -> None:
    """Confirm SQLite WAL mode is active and connections close cleanly after queries."""
    headers = {'x-overlord-token': 'test-secret-token'}
    assert isolated_client.get('/api/events', headers=headers).status_code == 200

    with main.con() as conn:
        mode = conn.execute('PRAGMA journal_mode').fetchone()[0]
        assert str(mode).lower() == 'wal'
        busy = conn.execute('PRAGMA busy_timeout').fetchone()[0]
        assert busy == 5000
