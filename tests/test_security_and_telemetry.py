"""Unit and security regression tests for auth, CSRF, WebSockets, rules, and telemetry."""

from __future__ import annotations

import subprocess
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app import main, security, telemetry


@pytest.fixture()
def sec_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    """Provide an isolated TestClient with rate limiters reset per test."""
    monkeypatch.setattr(main, 'DB', tmp_path / 'security-test.db')
    monkeypatch.setattr(main, 'TOKEN', 'strong-test-token-value')
    main.SAMPLES.clear()
    main.CLIENTS.clear()
    main.AUTH_LIMITER.reset()
    main.MUTATION_LIMITER.reset()
    with TestClient(main.app) as client:
        yield client
    main.AUTH_LIMITER.reset()
    main.MUTATION_LIMITER.reset()


def test_placeholder_token_blocks_api_even_when_presented(
    sec_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reject placeholder tokens fail-closed with 503 even if the caller sends that literal."""
    monkeypatch.setattr(main, 'TOKEN', 'REPLACE_WITH_RANDOM_TOKEN')
    res = sec_client.get('/api/status', headers={'x-overlord-token': 'REPLACE_WITH_RANDOM_TOKEN'})
    assert res.status_code == 503


def test_auth_rate_limiting_triggers_429(
    sec_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Repeated failed token attempts trigger HTTP 429 with Retry-After header."""
    small_limiter = security.SlidingWindowRateLimiter(max_requests=3, window_seconds=60)
    monkeypatch.setattr(main, 'AUTH_LIMITER', small_limiter)

    for _ in range(3):
        bad = sec_client.get('/api/status', headers={'x-overlord-token': 'wrong-token'})
        assert bad.status_code == 401

    blocked = sec_client.get('/api/status', headers={'x-overlord-token': 'strong-test-token-value'})
    assert blocked.status_code == 429
    assert int(blocked.headers['retry-after']) >= 1


def test_csrf_origin_and_sec_fetch_site_protection(
    sec_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Mutating endpoints reject cross-origin requests and allow same-origin or allowlisted."""
    headers = {
        'x-overlord-token': 'strong-test-token-value',
        'origin': 'https://evil.example',
    }
    res = sec_client.post('/api/snapshots', headers=headers)
    assert res.status_code == 403

    res_fetch_site = sec_client.post(
        '/api/snapshots',
        headers={
            'x-overlord-token': 'strong-test-token-value',
            'sec-fetch-site': 'cross-site',
        },
    )
    assert res_fetch_site.status_code == 403

    same_origin = sec_client.post(
        '/api/snapshots',
        headers={
            'x-overlord-token': 'strong-test-token-value',
            'origin': 'http://testserver',
        },
    )
    assert same_origin.status_code == 200

    monkeypatch.setenv('OVERLORD_ALLOWED_ORIGINS', 'https://ops.example')
    allowlisted = sec_client.post(
        '/api/snapshots',
        headers={
            'x-overlord-token': 'strong-test-token-value',
            'origin': 'https://ops.example',
            'sec-fetch-site': 'cross-site',
        },
    )
    assert allowlisted.status_code == 200


def test_unauthenticated_mode_loopback_vs_remote(monkeypatch: pytest.MonkeyPatch) -> None:
    """When TOKEN is empty, loopback is permitted but remote non-loopback IPs are denied."""
    monkeypatch.setattr(main, 'TOKEN', '')
    monkeypatch.delenv('OVERLORD_ALLOW_UNAUTHENTICATED_REMOTE', raising=False)

    local_req = SimpleNamespace(
        client=SimpleNamespace(host='127.0.0.1'),
        headers={'host': '127.0.0.1:8282'},
    )
    main.authorize_http(local_req)  # type: ignore[arg-type]

    remote_req = SimpleNamespace(
        client=SimpleNamespace(host='203.0.113.10'),
        headers={'host': 'example.com:8282'},
    )
    with pytest.raises(HTTPException) as exc_info:
        main.authorize_http(remote_req)  # type: ignore[arg-type]
    assert exc_info.value.status_code == 401

    monkeypatch.setenv('OVERLORD_ALLOW_UNAUTHENTICATED_REMOTE', '1')
    main.authorize_http(remote_req)  # type: ignore[arg-type]


def test_websocket_origin_query_param_and_first_frame_auth(sec_client: TestClient) -> None:
    """WebSocket rejects bad origins/query tokens and authenticates via header or first frame."""
    with pytest.raises(WebSocketDisconnect):
        with sec_client.websocket_connect(
            '/ws',
            headers={
                'origin': 'https://evil.example',
                'x-overlord-token': 'strong-test-token-value',
            },
        ):
            pass

    with pytest.raises(WebSocketDisconnect):
        with sec_client.websocket_connect('/ws?token=strong-test-token-value'):
            pass

    with sec_client.websocket_connect(
        '/ws',
        headers={'x-overlord-token': 'strong-test-token-value'},
    ) as ws:
        assert ws is not None

    with sec_client.websocket_connect('/ws') as ws:
        ws.send_json({'type': 'auth', 'token': 'strong-test-token-value'})
        reply = ws.receive_json()
        assert reply == {'type': 'auth_ok'}

    with pytest.raises(WebSocketDisconnect):
        with sec_client.websocket_connect('/ws') as ws:
            ws.send_json({'type': 'auth', 'token': 'wrong-token'})
            ws.receive_json()


def test_inspect_rules_triggers_and_respects_cooldown(sec_client: TestClient) -> None:
    """Rule inspection logs events when threshold matches and throttles repeats via cooldown."""
    headers = {'x-overlord-token': 'strong-test-token-value'}
    sec_client.post(
        '/api/rules',
        headers=headers,
        json={
            'name': 'Test CPU spike',
            'metric': 'cpu',
            'operator': '>=',
            'threshold': 50,
            'cooldown': 300,
        },
    )

    main.inspect_rules({'cpu': 75.0, 'memory': 10.0, 'disk': 10.0, 'swap': 0.0})
    main.inspect_rules({'cpu': 80.0, 'memory': 10.0, 'disk': 10.0, 'swap': 0.0})

    events = sec_client.get('/api/events', headers=headers).json()
    rule_events = [ev for ev in events if ev['kind'] == 'rule' and ev['title'] == 'Test CPU spike']
    assert len(rule_events) == 1


def test_cli_inventory_wrappers_sanitize_errors_and_parse_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Systemd and Docker CLI wrappers parse valid output and sanitize subprocess failures."""
    monkeypatch.setattr(telemetry.shutil, 'which', lambda name: f'/usr/bin/{name}')

    def fake_run_ok(args: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        if 'systemctl' in args[0]:
            return subprocess.CompletedProcess(
                args=args,
                returncode=0,
                stdout='ssh.service loaded active running OpenBSD Secure Shell server\n',
                stderr='',
            )
        return subprocess.CompletedProcess(
            args=args,
            returncode=0,
            stdout='{"Names":"api","Image":"python:3.12","Status":"Up","Ports":"8282"}\n',
            stderr='',
        )

    monkeypatch.setattr(telemetry.subprocess, 'run', fake_run_ok)
    svc = telemetry.query_systemd_services()
    assert svc['available'] is True
    assert svc['items'][0]['name'] == 'ssh.service'

    ctr = telemetry.query_docker_containers()
    assert ctr['available'] is True
    assert ctr['items'][0]['Names'] == 'api'

    def fake_timeout(args: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd=args, timeout=5)

    monkeypatch.setattr(telemetry.subprocess, 'run', fake_timeout)
    svc_err = telemetry.query_systemd_services()
    assert svc_err['available'] is False
    assert '/usr/bin' not in (svc_err['error'] or '')


def test_evaluate_diagnostics_severity_levels() -> None:
    """Heuristic diagnostics produce good, warning, and critical findings accurately."""
    ok = telemetry.evaluate_diagnostics({'cpu': 10, 'memory': 20, 'disk': 30, 'swap': 0})
    assert ok['findings'][0]['severity'] == 'good'

    warn = telemetry.evaluate_diagnostics({'cpu': 78, 'memory': 92, 'disk': 50, 'swap': 0})
    severities = {item['severity'] for item in warn['findings']}
    assert severities == {'warning', 'critical'}
