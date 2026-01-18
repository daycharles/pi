/* GateWise Web UI - Simple admin dashboard */

const API = {
  login: '/api/admin/login',
  status: '/api/admin/status',
  users: '/api/admin/users',
  settings: '/api/admin/settings',
  devices: '/api/admin/devices',
  events: '/api/admin/events',
};

function $(id) { return document.getElementById(id); }

async function apiFetch(url, opts = {}) {
  const token = localStorage.getItem('gw_token');
  const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
  if (token) headers['Authorization'] = `Bearer ${token}`;
  const res = await fetch(url, { ...opts, headers });
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = text; }
  if (!res.ok) throw new Error((data && data.detail) ? data.detail : `HTTP ${res.status}`);
  return data;
}

async function login() {
  const password = $('password').value.trim();
  $('loginError').textContent = '';
  $('loginError').classList.add('hidden');
  try {
    const data = await apiFetch(API.login, { method: 'POST', body: JSON.stringify({ username: 'admin', password }) });
    localStorage.setItem('gw_token', data.token);
    console.log('Token stored, hiding login...');
    $('loginView').classList.add('hidden');
    $('logout').classList.remove('hidden');
    console.log('Showing main view...');
    const mainView = $('mainView');
    if (!mainView) { alert('mainView element not found!'); return; }
    mainView.classList.remove('hidden');
    console.log('Starting bootstrap...');
    await bootstrap();
  } catch (e) {
    $('loginError').textContent = e.message;
    $('loginError').classList.remove('hidden');
  }
}

function logout() {
  localStorage.removeItem('gw_token');
  location.reload();
}

async function bootstrap() {
  try {
    console.log('Starting bootstrap...');
    await refreshStatus();
    console.log('Status loaded');
    await loadSettings();
    console.log('Settings loaded');
    await loadUsers();
    console.log('Users loaded');
    await loadDevices();
    console.log('Devices loaded');
    await loadEvents();
    console.log('Events loaded');
  } catch (e) {
    console.error('Bootstrap error:', e);
    alert('Error loading data: ' + e.message);
  }
}

async function refreshStatus() {
  try {
    await apiFetch(API.status);
    $('status').textContent = 'Pi: online';
  } catch {
    $('status').textContent = 'Pi: offline';
  }
}

async function loadSettings() {
  const data = await apiFetch(API.settings);
  const s = data.settings || {};
  $('maxCacheAgeDays').value = s.max_cache_age_days || 30;
  $('staleMode').value = s.stale_mode || 'warn_only';
  $('defaultUnlockMs').value = s.default_unlock_ms || 5000;
}

async function saveSettings(e) {
  e?.preventDefault();
  const payload = {
    settings: {
      max_cache_age_days: Number($('maxCacheAgeDays').value),
      stale_mode: $('staleMode').value,
      default_unlock_ms: Number($('defaultUnlockMs').value),
    },
    blackout: {}
  };
  try {
    await apiFetch(API.settings, { method: 'POST', body: JSON.stringify(payload) });
    $('settingsSaved').classList.remove('hidden');
    setTimeout(() => $('settingsSaved').classList.add('hidden'), 2000);
  } catch (e) {
    alert('Error: ' + e.message);
  }
}

async function loadUsers() {
  const users = await apiFetch(API.users);
  const container = $('users');
  if (!container) { console.error('users container not found'); return; }
  container.innerHTML = '';
  if (!users || users.length === 0) {
    container.innerHTML = '<p>No users added yet</p>';
    return;
  }
  for (const u of users) {
    const div = document.createElement('div');
    div.innerHTML = `<div><strong>${escapeHtml(u.name)}</strong> <code>${u.uid}</code> <small>(${u.role})</small></div>`;
    container.appendChild(div);
  }
}

async function saveUser(e) {
  e?.preventDefault();
  const uid = $('uid').value.trim().toUpperCase();
  const name = $('name').value.trim();
  const role = $('role').value;
  if (!uid || !name) { alert('UID and Name required'); return; }
  try {
    await apiFetch(API.users, { method: 'POST', body: JSON.stringify({ uid, name, role, enabled: true }) });
    $('uid').value = '';
    $('name').value = '';
    await loadUsers();
    alert('User added');
  } catch (e) {
    alert('Error: ' + e.message);
  }
}

async function loadDevices() {
  const devices = await apiFetch(API.devices);
  const container = $('doors');
  container.innerHTML = '';
  for (const d of devices) {
    const div = document.createElement('div');
    div.innerHTML = `<div><strong>${escapeHtml(d.name)}</strong> <code>${d.device_id}</code> <small>${d.ip || '?'}</small></div>`;
    container.appendChild(div);
  }
  if (devices.length === 0) container.innerHTML = '<p>No devices paired</p>';
}

async function loadEvents() {
  const events = await apiFetch(API.events);
  const container = $('events');
  container.innerHTML = '';
  if (events.length === 0) { container.innerHTML = '<p>No events</p>'; return; }
  const table = document.createElement('table');
  table.innerHTML = '<thead><tr><th>Time</th><th>Device</th><th>UID</th><th>Result</th></tr></thead><tbody></tbody>';
  const tbody = table.querySelector('tbody');
  for (const e of events.slice(0, 50)) {
    const tr = document.createElement('tr');
    tr.innerHTML = `<td><small>${escapeHtml(e.ts)}</small></td><td><small>${escapeHtml(e.device_id)}</small></td><td>${e.uid ? escapeHtml(e.uid) : '-'}</td><td>${escapeHtml(e.result)}</td>`;
    tbody.appendChild(tr);
  }
  container.appendChild(table);
}

function escapeHtml(s) {
  return String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
}

window.addEventListener('DOMContentLoaded', () => {
  $('loginForm').onsubmit = (e) => { e.preventDefault(); login(); };
  $('logout').onclick = logout;
  $('settingsForm').onsubmit = saveSettings;
  $('addUserForm').onsubmit = saveUser;
  if (localStorage.getItem('gw_token')) {
    $('loginView').classList.add('hidden');
    $('mainView').classList.remove('hidden');
    $('logout').classList.remove('hidden');
    bootstrap().catch(e => { localStorage.removeItem('gw_token'); alert('Session expired'); });
  }
  setInterval(refreshStatus, 5000);
});
