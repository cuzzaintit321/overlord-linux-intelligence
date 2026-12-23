'use strict';

const byId = (id) => document.getElementById(id);

const VIEW_TITLES = {
  overview: 'Mission Control',
  processes: 'Process X-Ray',
  containers: 'Docker Fleet',
  services: 'System Services',
  storage: 'Storage & Network',
  automation: 'Automation Rules',
  events: 'Event Timeline',
  snapshots: 'Time Machine',
  diagnostics: 'Diagnostics',
};

const DEFAULT_SUBTITLE = 'Live telemetry from your Linux machine';

let token = sessionStorage.getItem('overlord_token') || '';
let historySamples = [];
let currentView = 'overview';
let socket = null;
let reconnectTimer = null;
let notifyTimer = null;
let procData = [];
let svcData = [];

function clampPercent(value) {
  const numeric = Number(value);
  if (!Number.isFinite(numeric)) {
    return 0;
  }
  return Math.max(0, Math.min(100, numeric));
}

function formatGiB(bytesCount) {
  const numeric = Number(bytesCount);
  if (!Number.isFinite(numeric)) {
    return '0.0 GB';
  }
  return `${(numeric / 1024 ** 3).toFixed(1)} GB`;
}

function notify(message) {
  const subtitle = byId('subtitle');
  subtitle.textContent = message;
  clearTimeout(notifyTimer);
  notifyTimer = setTimeout(() => {
    subtitle.textContent = DEFAULT_SUBTITLE;
  }, 5000);
}

async function api(path, opts = {}) {
  const headers = {
    'Content-Type': 'application/json',
    ...(token ? { 'x-overlord-token': token } : {}),
    ...(opts.headers || {}),
  };
  const response = await fetch(`/api/${path}`, { ...opts, headers });
  if (!response.ok) {
    const errorText = (await response.text()).slice(0, 180);
    throw new Error(`HTTP ${response.status} ${errorText}`);
  }
  return response.json();
}

function createEl(tag, options = {}) {
  const el = document.createElement(tag);
  if (options.className) {
    el.className = options.className;
  }
  if (options.text !== undefined) {
    el.textContent = String(options.text);
  }
  if (options.type) {
    el.type = options.type;
  }
  return el;
}

function renderHostInfo(t) {
  const hostInfo = byId('hostInfo');
  const rows = [
    ['HOSTNAME: ', t.hostname || 'unknown', true],
    ['OS: ', t.os || 'unknown', false],
    [
      'LOAD: ',
      Array.isArray(t.load) ? t.load.map((n) => Number(n).toFixed(2)).join(' / ') : '',
      false,
    ],
    ['NETWORK RX: ', formatGiB(t.network?.received || 0), false],
    ['NETWORK TX: ', formatGiB(t.network?.sent || 0), false],
  ];

  const nodes = [];
  rows.forEach(([label, val, bold], index) => {
    const row = document.createElement('div');
    row.appendChild(document.createTextNode(label));
    if (bold) {
      row.appendChild(createEl('b', { text: val }));
    } else {
      row.appendChild(document.createTextNode(String(val)));
    }
    nodes.push(row);
    if (index < rows.length - 1) {
      nodes.push(createEl('hr', { className: 'host-divider' }));
    }
  });
  hostInfo.replaceChildren(...nodes);
}

function drawTelemetry(t) {
  const cpuPct = clampPercent(t.cpu);
  const memPct = clampPercent(t.memory);
  const diskPct = clampPercent(t.disk);

  byId('host').textContent = t.hostname || 'LOCAL HOST';
  byId('connection').textContent = `● LIVE / ${t.hostname || 'HOST'}`;
  byId('cpu').textContent = `${cpuPct.toFixed(1)}%`;
  byId('memory').textContent = `${memPct.toFixed(1)}%`;
  byId('disk').textContent = `${diskPct.toFixed(1)}%`;
  byId('cpuBar').style.width = `${cpuPct}%`;
  byId('memBar').style.width = `${memPct}%`;
  byId('diskBar').style.width = `${diskPct}%`;
  byId('processCount').textContent = String(t.processes ?? '--');
  byId('ram').textContent = `${formatGiB(t.memory_total)} installed`;
  byId('free').textContent = `${formatGiB(t.disk_free)} available`;
  byId('uptime').textContent = `Uptime ${(Number(t.uptime || 0) / 86400).toFixed(1)} days`;
  const coreCount = Array.isArray(t.cpu_per_core) ? t.cpu_per_core.length : 0;
  byId('cores').textContent = `${coreCount} logical CPU cores`;

  renderHostInfo(t);

  historySamples.push(t);
  if (historySamples.length > 120) {
    historySamples.shift();
  }

  for (const [key, lineId] of [
    ['cpu', 'cpuLine'],
    ['memory', 'memLine'],
  ]) {
    const points = historySamples
      .map((sample, index) => {
        const x = ((index * 600) / 119).toFixed(2);
        const y = (220 - clampPercent(sample[key]) * 2.15).toFixed(2);
        return `${x},${y}`;
      })
      .join(' ');
    byId(lineId).setAttribute('points', points);
  }
}

function renderEmptyRow(colSpan, message = 'No entries available.') {
  const tr = document.createElement('tr');
  const td = createEl('td', { className: 'muted', text: message });
  td.colSpan = colSpan;
  tr.appendChild(td);
  return tr;
}

function renderTable(tbodyId, items, colSpan, buildRow) {
  const tbody = byId(tbodyId);
  if (!items || items.length === 0) {
    tbody.replaceChildren(renderEmptyRow(colSpan));
    return;
  }
  tbody.replaceChildren(...items.map(buildRow));
}

function renderProcesses() {
  const query = byId('processSearch').value.toLowerCase();
  const filtered = procData.filter((p) =>
    [p.name, p.username, p.pid].join(' ').toLowerCase().includes(query)
  );
  renderTable('processRows', filtered, 6, (p) => {
    const tr = document.createElement('tr');
    tr.appendChild(createEl('td', { text: p.pid ?? '' }));
    tr.appendChild(createEl('td', { text: p.name ?? '' }));
    tr.appendChild(createEl('td', { text: p.username ?? '' }));
    tr.appendChild(createEl('td', { text: Number(p.cpu_percent || 0).toFixed(1) }));
    tr.appendChild(createEl('td', { text: Number(p.memory_percent || 0).toFixed(1) }));
    const statusTd = document.createElement('td');
    statusTd.appendChild(createEl('span', { className: 'pill', text: p.status ?? '' }));
    tr.appendChild(statusTd);
    return tr;
  });
}

function renderServices() {
  const query = byId('serviceSearch').value.toLowerCase();
  const filtered = svcData.filter((s) =>
    [s.name, s.description].join(' ').toLowerCase().includes(query)
  );
  renderTable('serviceRows', filtered, 3, (s) => {
    const tr = document.createElement('tr');
    tr.appendChild(createEl('td', { text: s.name ?? '' }));
    const stateTd = document.createElement('td');
    stateTd.appendChild(createEl('span', { className: 'pill', text: s.active ?? '' }));
    tr.appendChild(stateTd);
    tr.appendChild(createEl('td', { text: s.description ?? '' }));
    return tr;
  });
}

function renderDisks(diskList) {
  const container = byId('disks');
  if (!diskList || diskList.length === 0) {
    container.replaceChildren(createEl('p', { className: 'muted', text: 'No disk partitions reported.' }));
    return;
  }
  const nodes = diskList.map((part) => {
    const wrap = createEl('div', { className: 'storage-item' });
    wrap.appendChild(createEl('b', { text: part.mount || '/' }));
    wrap.appendChild(
      createEl('div', {
        className: 'muted',
        text: `${part.device} · ${clampPercent(part.percent)}% · ${formatGiB(part.used)} of ${formatGiB(part.total)}`,
      })
    );
    const bar = createEl('div', { className: 'bar' });
    const fill = createEl('div', { className: 'fill' });
    fill.style.width = `${clampPercent(part.percent)}%`;
    bar.appendChild(fill);
    wrap.appendChild(bar);
    return wrap;
  });
  container.replaceChildren(...nodes);
}

function renderInterfaces(interfaceList) {
  const container = byId('interfaces');
  if (!interfaceList || interfaceList.length === 0) {
    container.replaceChildren(createEl('p', { className: 'muted', text: 'No network interfaces reported.' }));
    return;
  }
  const nodes = interfaceList.map((iface) => {
    const wrap = createEl('div', { className: 'interface-item' });
    wrap.appendChild(createEl('b', { text: iface.name || '' }));
    wrap.appendChild(document.createTextNode(' '));
    wrap.appendChild(createEl('span', { className: 'pill', text: iface.up ? 'UP' : 'DOWN' }));
    wrap.appendChild(
      createEl('div', {
        className: 'muted',
        text: Array.isArray(iface.addresses) ? iface.addresses.join(' · ') : '',
      })
    );
    return wrap;
  });
  container.replaceChildren(...nodes);
}

async function removeRule(id) {
  if (!window.confirm('Remove this alert rule?')) {
    return;
  }
  try {
    await api(`rules/${id}`, { method: 'DELETE' });
    await loadView('automation');
  } catch (err) {
    notify(`Request failed: ${err.message}`);
  }
}

async function inspectSnapshot(id) {
  try {
    const detail = await api(`snapshots/${id}`);
    byId('snapshotDetail').textContent = JSON.stringify(detail, null, 2);
  } catch (err) {
    notify(`Request failed: ${err.message}`);
  }
}

async function loadView(view) {
  try {
    if (view === 'overview') {
      const data = await api('status');
      historySamples = [];
      (data.history || []).forEach(drawTelemetry);
      drawTelemetry(data.telemetry);
    } else if (view === 'processes') {
      procData = await api('processes');
      renderProcesses();
    } else if (view === 'containers') {
      const data = await api('containers');
      byId('dockerMessage').textContent = data.available
        ? 'Docker CLI connected'
        : data.error || 'Docker unavailable';
      renderTable('dockerRows', data.items, 4, (c) => {
        const tr = document.createElement('tr');
        tr.appendChild(createEl('td', { text: c.Names ?? '' }));
        tr.appendChild(createEl('td', { text: c.Image ?? '' }));
        tr.appendChild(createEl('td', { text: c.Status ?? '' }));
        tr.appendChild(createEl('td', { text: c.Ports ?? '' }));
        return tr;
      });
    } else if (view === 'services') {
      const data = await api('services');
      byId('serviceMessage').textContent = data.available
        ? 'Systemd connected'
        : data.error || 'Systemd unavailable';
      svcData = data.items || [];
      renderServices();
    } else if (view === 'storage') {
      const [diskList, ifaceList] = await Promise.all([api('disks'), api('network')]);
      renderDisks(diskList);
      renderInterfaces(ifaceList);
    } else if (view === 'automation') {
      const ruleList = await api('rules');
      renderTable('ruleRows', ruleList, 5, (r) => {
        const tr = document.createElement('tr');
        tr.appendChild(createEl('td', { text: r.name ?? '' }));
        tr.appendChild(createEl('td', { text: `${r.metric} ${r.operator} ${r.threshold}%` }));
        tr.appendChild(createEl('td', { text: `${r.cooldown}s` }));
        tr.appendChild(createEl('td', { text: r.enabled ? 'Enabled' : 'Disabled' }));
        const actionTd = document.createElement('td');
        const btn = createEl('button', { className: 'action', text: 'Remove', type: 'button' });
        btn.addEventListener('click', () => removeRule(r.id));
        actionTd.appendChild(btn);
        tr.appendChild(actionTd);
        return tr;
      });
    } else if (view === 'events') {
      const eventList = await api('events');
      renderTable('eventRows', eventList, 5, (ev) => {
        const tr = document.createElement('tr');
        tr.appendChild(createEl('td', { text: ev.at ?? '' }));
        tr.appendChild(createEl('td', { text: ev.kind ?? '' }));
        const sevTd = document.createElement('td');
        sevTd.appendChild(createEl('span', { className: 'pill', text: ev.severity ?? '' }));
        tr.appendChild(sevTd);
        tr.appendChild(createEl('td', { text: ev.title ?? '' }));
        tr.appendChild(createEl('td', { text: ev.details ?? '' }));
        return tr;
      });
    } else if (view === 'snapshots') {
      const snapList = await api('snapshots');
      renderTable('snapshotRows', snapList, 3, (s) => {
        const tr = document.createElement('tr');
        tr.appendChild(createEl('td', { text: `#${s.id}` }));
        tr.appendChild(createEl('td', { text: s.at ?? '' }));
        const actionTd = document.createElement('td');
        const btn = createEl('button', { className: 'action', text: 'View JSON', type: 'button' });
        btn.addEventListener('click', () => inspectSnapshot(s.id));
        actionTd.appendChild(btn);
        tr.appendChild(actionTd);
        return tr;
      });
    } else if (view === 'diagnostics') {
      const data = await api('diagnostics');
      const nodes = (data.findings || []).map((f) => {
        const card = createEl('div', { className: 'card finding-card' });
        card.appendChild(createEl('b', { text: f.title ?? '' }));
        card.appendChild(createEl('p', { className: 'muted', text: f.recommendation ?? '' }));
        return card;
      });
      byId('findings').replaceChildren(...nodes);
    }
  } catch (err) {
    notify(`Request failed: ${err.message}`);
  }
}

function navigate(view) {
  if (!VIEW_TITLES[view]) {
    return;
  }
  currentView = view;
  document.querySelectorAll('.section').forEach((el) => {
    el.classList.toggle('active', el.id === view);
  });
  document.querySelectorAll('[data-view]').forEach((el) => {
    const isActive = el.dataset.view === view;
    el.classList.toggle('active', isActive);
    if (isActive) {
      el.setAttribute('aria-current', 'page');
    } else {
      el.removeAttribute('aria-current');
    }
  });
  byId('title').textContent = VIEW_TITLES[view];
  loadView(view);
}

async function createRule() {
  try {
    await api('rules', {
      method: 'POST',
      body: JSON.stringify({
        name: byId('ruleName').value,
        metric: byId('ruleMetric').value,
        operator: byId('ruleOp').value,
        threshold: Number(byId('ruleThreshold').value),
      }),
    });
    byId('ruleName').value = '';
    await loadView('automation');
  } catch (err) {
    notify(`Failed to create rule: ${err.message}`);
  }
}

async function saveSnapshot() {
  try {
    await api('snapshots', { method: 'POST' });
    notify('Snapshot captured');
    if (currentView === 'snapshots') {
      await loadView('snapshots');
    }
  } catch (err) {
    notify(`Failed to save snapshot: ${err.message}`);
  }
}

async function downloadBackup() {
  try {
    const data = await api('export');
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'overlord-export.json';
    link.click();
    URL.revokeObjectURL(url);
  } catch (err) {
    notify(`Export failed: ${err.message}`);
  }
}

function connectWebSocket() {
  if (socket) {
    socket.onopen = null;
    socket.onmessage = null;
    socket.onclose = null;
    socket.close();
  }
  clearTimeout(reconnectTimer);

  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const ws = new WebSocket(`${proto}//${window.location.host}/ws`);
  socket = ws;

  ws.onopen = () => {
    if (token) {
      ws.send(JSON.stringify({ type: 'auth', token }));
    }
    byId('connection').textContent = '● CONNECTED';
  };

  ws.onmessage = (event) => {
    try {
      const msg = JSON.parse(event.data);
      if (msg.type === 'telemetry' && msg.data) {
        drawTelemetry(msg.data);
      }
    } catch {
      // Ignore malformed frames
    }
  };

  ws.onclose = (event) => {
    byId('connection').textContent = '● DISCONNECTED';
    if (event.code === 1008) {
      notify('WebSocket authentication required. Click Token to configure access.');
      return;
    }
    reconnectTimer = setTimeout(connectWebSocket, 4000);
  };
}

function bindEvents() {
  document.querySelectorAll('[data-view]').forEach((btn) => {
    btn.addEventListener('click', () => navigate(btn.dataset.view));
  });

  byId('configure').addEventListener('click', () => {
    const entered = window.prompt(
      'Optional OVERLORD_TOKEN. Leave blank to clear browser session token.',
      token
    );
    if (entered !== null) {
      token = entered.trim();
      sessionStorage.setItem('overlord_token', token);
      connectWebSocket();
      loadView(currentView);
    }
  });

  byId('processSearch').addEventListener('input', renderProcesses);
  byId('serviceSearch').addEventListener('input', renderServices);
  byId('refreshProcessesBtn').addEventListener('click', () => loadView('processes'));
  byId('refreshContainersBtn').addEventListener('click', () => loadView('containers'));
  byId('refreshServicesBtn').addEventListener('click', () => loadView('services'));
  byId('refreshEventsBtn').addEventListener('click', () => loadView('events'));
  byId('refreshDiagnosticsBtn').addEventListener('click', () => loadView('diagnostics'));
  byId('createRuleBtn').addEventListener('click', createRule);
  byId('quickSnapshotBtn').addEventListener('click', saveSnapshot);
  byId('captureSnapshotBtn').addEventListener('click', saveSnapshot);
  byId('quickDiagnoseBtn').addEventListener('click', () => navigate('diagnostics'));
  byId('exportBackupBtn').addEventListener('click', downloadBackup);
}

bindEvents();
connectWebSocket();
loadView('overview');
