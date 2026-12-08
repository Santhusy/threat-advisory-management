'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');

const read = file => fs.readFileSync(file, 'utf8');
const app = read('frontend/src/App.jsx');
const modules = read('frontend/src/ModulePages.jsx');
const styles = read('frontend/src/styles.css');
const server = read('src/server.js');
const build = read('build.sh');
const vite = read('frontend/vite.config.js');
const api = read('frontend/src/api.js');

test('React is the single production frontend at the site root', () => {
  assert.ok(vite.includes('base: "/"'));
  assert.ok(vite.includes('outDir: "../public"'));
  assert.ok(server.includes("u.pathname==='/'||u.pathname==='/react'||u.pathname==='/react/'"));
  assert.equal(server.includes("u.pathname==='/legacy'||u.pathname==='/legacy/'"), false);
  assert.equal(app.includes('/legacy/'), false);
  assert.equal(build.includes('src/public'), false);
});

test('React app uses the backend authentication and password recovery APIs', () => {
  for (const route of ['/api/setup', '/api/login', '/api/me', '/api/password/forgot', '/api/password/reset']) {
    assert.ok(app.includes(route) || api.includes(route), 'Missing authentication endpoint: ' + route);
  }
  assert.ok(app.includes('SESSION_IDLE_TIMEOUT_MS = 5 * 60 * 1000'));
  assert.ok(app.includes('visibilitychange'));
});

test('React Impact Results prevents stale requests and restores the finding workflow', () => {
  assert.ok(modules.includes('const requestSequence = useRef(0)'));
  assert.ok(modules.includes('new AbortController()'));
  assert.ok(modules.includes('requestId === requestSequence.current'));
  assert.ok(modules.includes('/api/result'));
  assert.ok(modules.includes('/api/export-results'));
});

test('React dashboard uses bounded summary data and visible-page refresh', () => {
  assert.ok(app.includes('api("/api/dashboard-summary"'));
  assert.equal(app.includes('api("/api/dashboard-data"'), false);
  assert.ok(app.includes('60000'));
  assert.ok(app.includes('document.visibilityState'));
  assert.ok(app.includes('High-risk CVE / EPSS watchlist'));
  assert.ok(app.includes('EPSS: High to low'));
  assert.ok(app.includes('CVSS: High to low'));
});

test('dashboard findings expose on-demand remediation history with recorded status', () => {
  assert.ok(app.includes('toggleFindingHistory(row)'));
  assert.ok(app.includes('/api/remediation/history?resultId='));
  assert.ok(app.includes('Current status'));
  assert.ok(app.includes('Not recorded for this event'));
});

test('Product Management integrates Product and Inventory tabs in React', () => {
  assert.ok(app.includes('id: "products", label: "Product Management"'));
  assert.equal(app.includes('id: "inventory"'), false);
  assert.ok(modules.includes('function ProductManagementPage({ user, initialTab })'));
  assert.ok(modules.includes('>Product Management</button>'));
  assert.ok(modules.includes('>Product Inventory</button>'));
  assert.ok(modules.includes('<ProductsPage user={user} />'));
  assert.ok(modules.includes('<InventoryPage user={user} />'));
});

test('React Inventory uses its dedicated paginated endpoint and component analysis queue', () => {
  assert.ok(modules.includes('/api/inventory-items?'));
  assert.ok(modules.includes('/api/inventory-analysis-status?ids='));
  assert.ok(modules.includes('New or updated components are automatically compared'));
  assert.ok(modules.includes('analysisStatus'));
});

test('React Threat Feeds and Source Catalog retain feed operations and history', () => {
  assert.ok(modules.includes('/api/feeds/status'));
  assert.ok(modules.includes('/api/feeds/refresh'));
  assert.ok(modules.includes('/api/feed-history'));
  assert.ok(modules.includes('Source refresh history'));
  assert.ok(modules.includes('EPSS synchronization'));
});

test('React Remediation records status-bearing audit history and notification controls', () => {
  assert.ok(modules.includes('/api/remediation/history?resultId='));
  assert.ok(modules.includes('Current action status'));
  assert.ok(modules.includes('Status: Not recorded for this event'));
  assert.ok(modules.includes('/api/admin/impact-email-settings'));
  assert.ok(modules.includes('/api/admin/impact-reminder'));
});

test('React Reports provides security posture, inventory health and vulnerability trends', () => {
  assert.ok(modules.includes('function ReportsPage({ user })'));
  for (const marker of ['Security Posture', 'Inventory Health', 'Vulnerability Trend Analysis', 'monthly', 'quarterly', 'yearly', 'Print / Save PDF', 'Export Excel']) {
    assert.ok(modules.includes(marker), 'Missing Reports capability: ' + marker);
  }
});

test('React Administration retains team, user and authentication settings', () => {
  assert.ok(modules.includes('function AdministrationPage({ user'));
  assert.ok(modules.includes('initialTab'));
  assert.ok(modules.includes('/api/admin/auth-config'));
  assert.ok(modules.includes('/api/admin/storage-health'));
  assert.ok(modules.includes('Google Workspace'));
});

test('React styling retains responsive navigation and accessibility motion settings', () => {
  for (const marker of ['.legacy-sidebar{', '.legacy-topbar{', '.legacy-mobile-menu', '@media(max-width:950px)', 'prefers-reduced-motion']) {
    assert.ok(styles.includes(marker), 'Missing responsive style: ' + marker);
  }
});
