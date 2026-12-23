"""Host telemetry collection, inventory queries, and local heuristic diagnostics."""

from __future__ import annotations

import json
import logging
import os
import platform
import shutil
import socket
import subprocess
import time
from datetime import UTC, datetime
from typing import Any

import psutil

logger = logging.getLogger('overlord.telemetry')

MAX_COMMAND_OUTPUT_CHARS = 12000


def utc_stamp() -> str:
    """Return the current UTC timestamp in ISO-8601 format (seconds precision)."""
    return datetime.now(UTC).isoformat(timespec='seconds')


def _run_readonly_cli(args: list[str], timeout: int = 5) -> dict[str, Any]:
    """Execute a fixed read-only CLI command with shell disabled and bounded output."""
    try:
        completed = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            shell=False,
        )
        raw_output = (
            completed.stdout
            if completed.returncode == 0
            else (completed.stderr or completed.stdout)
        )
        return {
            'ok': completed.returncode == 0,
            'output': (raw_output or '')[-MAX_COMMAND_OUTPUT_CHARS:],
            'code': completed.returncode,
        }
    except subprocess.TimeoutExpired:
        logger.warning('Command timed out after %ss: %s', timeout, args[0])
        return {'ok': False, 'output': 'Command timed out', 'code': -1}
    except (FileNotFoundError, OSError) as exc:
        logger.debug('Command unavailable (%s): %s', args[0], exc)
        return {'ok': False, 'output': 'Command unavailable', 'code': -1}


def collect_telemetry(hostname: str) -> dict[str, Any]:
    """Collect a point-in-time host telemetry snapshot using psutil."""
    disk = psutil.disk_usage('/')
    net = psutil.net_io_counters()
    vm = psutil.virtual_memory()
    swap = psutil.swap_memory()

    # Sample per-core CPU once so overall and per-core metrics measure the exact same window.
    per_core = psutil.cpu_percent(interval=None, percpu=True)
    cpu_total = round(sum(per_core) / len(per_core), 1) if per_core else 0.0

    temps: dict[str, list[dict[str, Any]]] = {}
    if hasattr(psutil, 'sensors_temperatures'):
        try:
            raw_temps = psutil.sensors_temperatures() or {}
            temps = {
                sensor: [
                    {'label': entry.label, 'current': entry.current}
                    for entry in entries
                ]
                for sensor, entries in raw_temps.items()
            }
        except (AttributeError, OSError, NotImplementedError, RuntimeError) as exc:
            logger.debug('Temperature sensors unavailable: %s', exc)

    return {
        'at': utc_stamp(),
        'hostname': hostname,
        'os': platform.platform(),
        'uptime': max(0, int(time.time() - psutil.boot_time())),
        'cpu': cpu_total,
        'cpu_per_core': per_core,
        'load': list(os.getloadavg()) if hasattr(os, 'getloadavg') else [],
        'memory': vm.percent,
        'memory_total': vm.total,
        'swap': swap.percent,
        'disk': disk.percent,
        'disk_free': disk.free,
        'disk_total': disk.total,
        'network': {
            'sent': net.bytes_sent if net else 0,
            'received': net.bytes_recv if net else 0,
        },
        'temps': temps,
        'processes': len(psutil.pids()),
    }


def list_processes(limit: int = 120) -> list[dict[str, Any]]:
    """Return running processes sorted by memory consumption descending."""
    entries: list[dict[str, Any]] = []
    attrs = ['pid', 'name', 'username', 'cpu_percent', 'memory_percent', 'status']
    for proc in psutil.process_iter(attrs):
        try:
            entries.append(proc.info)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return sorted(
        entries,
        key=lambda item: float(item.get('memory_percent') or 0.0),
        reverse=True,
    )[:limit]


def list_disks() -> list[dict[str, Any]]:
    """Return mounted non-pseudo disk partition usage statistics."""
    partitions: list[dict[str, Any]] = []
    for part in psutil.disk_partitions(all=False):
        try:
            usage = psutil.disk_usage(part.mountpoint)
            partitions.append({
                'device': part.device,
                'mount': part.mountpoint,
                'fstype': part.fstype,
                'total': usage.total,
                'used': usage.used,
                'percent': usage.percent,
            })
        except (PermissionError, OSError):
            continue
    return partitions


def list_network_interfaces() -> list[dict[str, Any]]:
    """Return IPv4/IPv6 addresses and link state for local network interfaces."""
    stats = psutil.net_if_stats()
    interfaces: list[dict[str, Any]] = []
    for name, addresses in psutil.net_if_addrs().items():
        if_stat = stats.get(name)
        interfaces.append({
            'name': name,
            'addresses': [
                addr.address
                for addr in addresses
                if addr.family in (socket.AF_INET, socket.AF_INET6)
            ],
            'up': bool(if_stat.isup) if if_stat else False,
        })
    return interfaces


def query_systemd_services(limit: int = 200) -> dict[str, Any]:
    """Query read-only systemd service unit states when systemctl is available."""
    systemctl_bin = shutil.which('systemctl')
    if not systemctl_bin:
        return {
            'available': False,
            'items': [],
            'error': 'Systemd CLI unavailable in this environment.',
        }

    result = _run_readonly_cli(
        [
            systemctl_bin,
            'list-units',
            '--type=service',
            '--all',
            '--no-pager',
            '--no-legend',
            '--plain',
        ],
        timeout=5,
    )
    items: list[dict[str, str]] = []
    if result['ok']:
        for line in result['output'].splitlines()[:limit]:
            parts = line.split(None, 4)
            if len(parts) >= 4:
                items.append({
                    'name': parts[0],
                    'load': parts[1],
                    'active': parts[2],
                    'sub': parts[3],
                    'description': parts[4] if len(parts) > 4 else '',
                })
        return {'available': True, 'items': items, 'error': None}

    return {
        'available': False,
        'items': [],
        'error': 'Systemd unavailable or permission denied; monitoring works without systemd.',
    }


def query_docker_containers(limit: int = 200) -> dict[str, Any]:
    """Query read-only Docker container inventory when Docker CLI is accessible."""
    docker_bin = shutil.which('docker')
    if not docker_bin:
        return {
            'available': False,
            'items': [],
            'error': 'Docker unavailable or permission denied; monitoring works without Docker.',
        }

    result = _run_readonly_cli(
        [docker_bin, 'ps', '-a', '--format', '{{json .}}'],
        timeout=5,
    )
    items: list[dict[str, Any]] = []
    if result['ok']:
        for line in result['output'].splitlines()[:limit]:
            try:
                parsed = json.loads(line)
                if isinstance(parsed, dict):
                    items.append(parsed)
            except ValueError:
                continue
        return {'available': True, 'items': items, 'error': None}

    return {
        'available': False,
        'items': [],
        'error': 'Docker unavailable or permission denied; monitoring works without Docker.',
    }


def evaluate_diagnostics(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Compute local threshold heuristic findings from current telemetry."""
    findings: list[dict[str, str]] = []
    checks = [
        ('cpu', 'CPU'),
        ('memory', 'Memory'),
        ('disk', 'Root filesystem'),
        ('swap', 'Swap'),
    ]
    for key, display in checks:
        value = snapshot.get(key)
        if value is None:
            continue
        if value >= 90:
            findings.append({
                'severity': 'critical',
                'title': f'{display} at {value}%',
                'recommendation': (
                    'Inspect top processes and recent events; avoid automatic restarts.'
                ),
            })
        elif value >= 75:
            findings.append({
                'severity': 'warning',
                'title': f'{display} at {value}%',
                'recommendation': 'Review usage trends and capacity.',
            })

    if not findings:
        findings = [{
            'severity': 'good',
            'title': 'No threshold violations detected',
            'recommendation': 'Review logs and system history for intermittent problems.',
        }]

    return {
        'findings': findings,
        'source': 'Local telemetry only; heuristic diagnostics, not AI',
    }
