'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = process.cwd();
const read = file => fs.readFileSync(path.join(root, file), 'utf8');

test('React is built as the single production frontend served at /', () => {
  const frontendPackage = JSON.parse(read('frontend/package.json'));
  const viteConfig = read('frontend/vite.config.js');
  const server = read('src/server.js');
  const build = read('build.sh');

  assert.equal(frontendPackage.dependencies.react, '19.3.1');
  assert.equal(frontendPackage.dependencies['react-dom'], '19.3.1');
  assert.equal(frontendPackage.devDependencies.vite, '6.4.6');
  assert.ok(viteConfig.includes('base: "/"'));
  assert.ok(viteConfig.includes('outDir: "../public"'));
  assert.ok(server.includes("u.pathname==='/'||u.pathname==='/react'||u.pathname==='/react/'"));
  assert.ok(server.includes("const staticPath=reactEntryRequest?'/index.html':u.pathname"));
  assert.ok(build.includes('npm install --prefix frontend --include=dev'));
  assert.ok(build.includes('npm run build --prefix frontend'));
  assert.ok(build.includes('rm -rf public'));
});

test('Node deployments serve only built React assets and redirect the removed legacy route', () => {
  const packageJson = JSON.parse(read('package.json'));
  const server = read('src/server.js');

  assert.equal(packageJson.scripts.build, 'bash build.sh');
  assert.ok(server.includes("const reactEntryRequest=u.pathname==='/'||u.pathname==='/react'||u.pathname==='/react/'"));
  assert.ok(server.includes("if(u.pathname==='/legacy'||u.pathname==='/legacy/')"));
  assert.ok(server.includes("location:'/'"));
  assert.equal(server.includes('legacyEntry'), false);
  assert.equal(fs.existsSync(path.join(root, 'src/public')), false);
});

test('React Impact Results first-load rendering does not dereference an unopened edit form', () => {
  const modules = read('frontend/src/ModulePages.jsx');
  const start = modules.indexOf('function ImpactResultsPage({ user }) {');
  const end = modules.indexOf('\nfunction RemediationPage', start);
  assert.ok(start >= 0 && end > start);
  const component = modules.slice(start, end);
  assert.equal(component.includes('editing.status ==='), false);
  assert.ok(component.includes('const requestSequence = useRef(0)'));
  assert.ok(component.includes('new AbortController()'));
  assert.ok(component.includes('requestId === requestSequence.current'));
});

test('React Impact Results restores legacy finding fields, actions, filters and audit detail', () => {
  const modules = read('frontend/src/ModulePages.jsx');
  const styles = read('frontend/src/styles.css');
  const start = modules.indexOf('function ImpactResultsPage({ user }) {');
  const end = modules.indexOf('\nfunction RemediationPage', start);
  const component = modules.slice(start, end);
  for (const field of ['Reported date', 'Source', 'EPSS percentile', 'CISA KEV', 'Priority', 'Matched item', 'Version check', 'Assigned team', 'Assigned SPOC / assignee', 'Patch verification', 'Patched version', 'Action status', 'Comment / update']) {
    assert.ok(component.includes(field), 'Missing legacy Impact Results field: ' + field);
  }
  assert.ok(component.includes('/api/remediation/history?resultId='));
  assert.ok(component.includes('/api/result'));
  assert.ok(component.includes('/api/export-results'));
  assert.ok(component.includes('tas_page_size'));
  assert.ok(styles.includes('.impact-results-table'));
  assert.ok(styles.includes('.impact-detail-dialog'));
});

test('Critical Advisory Management navigation requires the server-confirmed global enable flag', () => {
  const app = read('frontend/src/App.jsx');
  const loginStart = app.indexOf('const handleLogin = useCallback');
  const loginEnd = app.indexOf('const handleLogout', loginStart);
  const login = app.slice(loginStart, loginEnd);
  assert.ok(login.includes('const identity = await api("/api/me")'));
  assert.ok(login.includes('setUser(identity.user)'));
  assert.ok(app.includes('user?.criticalAdvisoryModuleEnabled === true'));
  assert.equal(app.includes('user?.criticalAdvisoryModuleEnabled !== false'), false);
});

test('React modules share the Threavise workspace design system', () => {
  const styles = read('frontend/src/styles.css');
  assert.ok(styles.includes('font-family:"Segoe UI",Arial,sans-serif;'));
  assert.ok(styles.includes('linear-gradient(180deg,#101b31 0%,#172744 100%)'));
  assert.ok(styles.includes('.content-card,.metric-card'));
  assert.ok(styles.includes('.primary-button,.secondary-button'));
});

test('React dashboard uses a bounded summary endpoint, not the full workspace response', () => {
  const app = read('frontend/src/App.jsx');
  const server = read('src/server.js');

  assert.ok(app.includes('api("/api/dashboard-summary"'));
  assert.equal(app.includes('api("/api/dashboard-data"'), false);
  assert.ok(app.includes('}, 60000)'));
  assert.ok(app.includes('document.visibilityState'));
  assert.ok(server.includes("u.pathname==='/api/dashboard-summary'"));
  assert.ok(server.includes('.slice(0,100).map(row=>{'));
  assert.ok(server.includes("teamStatusSummary"));
  assert.ok(server.includes("watchlistCounts"));
  assert.ok(server.includes("watchlist:highRisk.slice(0,500)"));
});

test('dashboard summary is scoped through the existing team access service', () => {
  const server = read('src/server.js');
  const teamAccess = read('src/services/team-access.js');

  const start = server.indexOf("if(req.method==='GET'&&u.pathname==='/api/dashboard-summary')");
  const end = server.indexOf("if(req.method==='GET'&&u.pathname==='/api/data')", start);
  assert.ok(start >= 0 && end > start);
  const route = server.slice(start, end);
  assert.ok(route.includes('teamScopedDashboardData(a.user)'));
  assert.ok(route.includes('recentResults'));
  assert.ok(teamAccess.includes('function teamScopedDashboardData(user)'));
});

test('Prisma Postgres remains the configured provider and PostgreSQL driver', () => {
  const readme = read('README.md');
  const env = read('.env.example');
  const store = read('src/storage/postgres-state-store.js');

  assert.ok(readme.includes('Prisma Postgres as its managed PostgreSQL database provider'));
  assert.ok(env.includes('Prisma Postgres connection string'));
  assert.ok(store.includes('process.env.DATABASE_URL'));
  assert.ok(store.includes("require('postgres')"));
  assert.equal(/Neon/i.test(readme + env + read('POSTGRESQL_MIGRATION.md')), false);
});

test('React is the only frontend; old URLs resolve to the same application', () => {
  const app = read('frontend/src/App.jsx');
  const modules = read('frontend/src/ModulePages.jsx');
  const frontendReadme = read('frontend/README.md');
  const server = read('src/server.js');

  assert.equal(app.includes('href="/legacy/"'), false);
  assert.ok(app.includes('href="/auth/google?returnTo=/"'));
  assert.ok(server.includes("u.pathname==='/'||u.pathname==='/react'||u.pathname==='/react/'"));
  assert.ok(server.includes("if(u.pathname==='/legacy'||u.pathname==='/legacy/')"));
  assert.ok(server.includes("location:'/'"));
  assert.ok(app.includes('<ModulePage pageId={activePage} user={user} />'));
  for (const page of ['ProductsPage', 'InventoryPage', 'ThreatIntelligencePage', 'ImpactResultsPage', 'RemediationPage', 'ReportsPage', 'AdministrationPage']) {
    assert.ok(modules.includes('function ' + page));
  }
  assert.ok(modules.includes('/api/remediation/history'));
  assert.ok(server.includes("u.pathname==='/api/remediation/history'"));
  assert.ok(app.includes('/api/password/forgot'));
  assert.ok(app.includes('/api/password/reset'));
  assert.ok(frontendReadme.includes('only supported Threavise browser frontend'));
  assert.ok(frontendReadme.includes('does not reset, migrate or modify database records'));
});

test('React restores standalone legacy workspace modules and access boundaries', () => {
  const app = read('frontend/src/App.jsx');
  const modules = read('frontend/src/ModulePages.jsx');
  for (const id of ['sources', 'notifications', 'priority', 'teams', 'reports', 'configurations']) {
    assert.ok(app.includes('id: "' + id + '"'), 'Missing React navigation entry: ' + id);
    assert.ok(modules.includes('case "' + id + '"'), 'Missing React module route: ' + id);
  }
  assert.ok(app.includes('item.superAdmin'));
  assert.ok(modules.includes('initialTab="teams"'));
  assert.ok(modules.includes('initialTab="settings"'));
  assert.ok(modules.includes('function ThreatIntelligencePage({ user, section = "feeds" })'));
  assert.ok(modules.includes('function RemediationPage({ user, section = "remediation" })'));
});

test('React source catalog includes persisted feed history and full feed configuration', () => {
  const modules = read('frontend/src/ModulePages.jsx');
  const feedRoutes = read('src/routes/feeds.js');
  assert.ok(modules.includes('api("/api/feed-history")'));
  assert.ok(modules.includes('api("/api/config")'));
  assert.ok(modules.includes('api("/api/feeds/test-rss"'));
  assert.ok(modules.includes('api("/api/source-test"'));
  assert.ok(modules.includes('Source refresh history'));
  assert.ok(modules.includes('Feed configuration'));
  assert.ok(modules.includes('EPSS synchronization'));
  assert.ok(feedRoutes.includes("u.pathname === '/api/feed-history'"));
  assert.ok(feedRoutes.includes("requireRole(a, res, ['admin'])"));
  assert.ok(feedRoutes.includes('db.feedLog'));
});

test('React notification and remediation screens retain status updates, reminders and audit history', () => {
  const modules = read('frontend/src/ModulePages.jsx');
  const server = read('src/server.js');
  assert.ok(modules.includes('api("/api/admin/impact-email-settings"'));
  assert.ok(modules.includes('api("/api/admin/impact-reminder"'));
  assert.ok(modules.includes('api("/api/remediation/history?resultId="'));
  assert.ok(modules.includes('Remediation history · '));
  assert.ok(modules.includes('previousStatus'));
  assert.ok(modules.includes('patchedVersion'));
  assert.ok(modules.includes('function saveRow(row)'));
  assert.ok(server.includes("u.pathname==='/api/remediation/history'"));
  assert.ok(server.includes("u.pathname==='/api/result'"));
});

test('React workspace uses the existing brand asset and dedicated operational UI styles', () => {
  const app = read('frontend/src/App.jsx');
  const styles = read('frontend/src/styles.css');
  assert.ok(app.includes('src="/threavise-logo.webp"'));
  assert.ok(styles.includes('.brand-logo-image'));
  assert.ok(styles.includes('.feed-log-details'));
  assert.ok(styles.includes('.audit-timeline'));
  assert.ok(styles.includes('.settings-toggle-grid'));
});


test('React Reports restores legacy custom ranges, monthly/quarterly/yearly grouping and report detail', () => {
  const modules = read('frontend/src/ModulePages.jsx');
  const styles = read('frontend/src/styles.css');
  const start = modules.indexOf('function ReportsPage({ user }) {');
  const end = modules.indexOf('\nfunction AdministrationPage', start);
  assert.ok(start >= 0 && end > start);
  const reports = modules.slice(start, end);
  for (const option of ['current-year', 'previous-year', 'custom', 'monthly', 'quarterly', 'yearly']) {
    assert.ok(reports.includes('"' + option + '"'), 'Missing report filter option: ' + option);
  }
  for (const feature of ['data?.auditLog', 'Component severity distribution', 'Components by team', 'Components by product', 'Potential duplicate groups', 'Missing inventory information', 'Identified vs. verified patched', 'Period-end vulnerability position']) {
    assert.ok(reports.includes(feature), 'Missing report view: ' + feature);
  }
  assert.ok(reports.includes('findingScope === "affected-and-verified-patched"'));
  assert.ok(reports.includes('downloadTable("Threavise_Report_" + report, exportRows, true)'));
  assert.ok(styles.includes('.reports-trend-chart'));
  assert.ok(styles.includes('.reports-data-note'));
});


test('React Reports Excel XML serializer uses valid JavaScript string escaping', () => {
  const modules = read('frontend/src/ModulePages.jsx');
  assert.ok(modules.includes('ss:Type=\\"String\\"'));
  assert.equal(modules.includes('ss:Type=\\\\"String\\\\"'), false);
});


test('React workspace restores the legacy dashboard layout and keeps its dashboard response bounded', () => {
  const app = read('frontend/src/App.jsx');
  const server = read('src/server.js');
  for (const label of [
    'Security overview', 'High-risk CVE / EPSS watchlist',
    'Team and action status overview', 'Remediation status distribution',
    'Impacts by team', 'Latest impact findings', 'Awaiting verification',
    'Refresh impact scan'
  ]) assert.ok(app.includes(label), 'Missing legacy dashboard element: ' + label);
  for (const field of ['teamStatusSummary', 'watchlistCounts', 'awaitingVerification', 'watchlistTotal']) {
    assert.ok(server.includes(field), 'Missing bounded dashboard summary field: ' + field);
  }
  assert.ok(app.includes('api("/api/dashboard-summary"'));
  assert.equal(app.includes('api("/api/dashboard-data"'), false);
});

test('React Product Management contains Product and Inventory tabs instead of separate sidebar items', () => {
  const app = read('frontend/src/App.jsx');
  const modules = read('frontend/src/ModulePages.jsx');
  assert.ok(app.includes('id: "products", label: "Product Management"'));
  assert.equal(app.includes('id: "inventory"'), false);
  assert.ok(modules.includes('function ProductManagementPage({ user, initialTab })'));
  assert.ok(modules.includes('>Products</button>'));
  assert.ok(modules.includes('>Product Inventory</button>'));
  assert.ok(modules.includes('<ProductsPage user={user} />'));
  assert.ok(modules.includes('<InventoryPage user={user} />'));
  assert.ok(modules.includes('case "inventory": return <ProductManagementPage user={user} initialTab="inventory" />'));
});

test('React Team Management restores the legacy Team and User Management tabs', () => {
  const modules = read('frontend/src/ModulePages.jsx');
  assert.ok(modules.includes('aria-label="Team Management modules"'));
  assert.ok(modules.includes('>Team Management</button>'));
  assert.ok(modules.includes('>User Management</button>'));
  assert.ok(modules.includes('initialTab="teams"'));
  assert.ok(modules.includes('initialTab="users"'));
});

test('React shell restores legacy topbar, sidebar collapse, notification panel and responsive shell styles', () => {
  const app = read('frontend/src/App.jsx');
  const styles = read('frontend/src/styles.css');
  for (const text of ['legacy-theme-toggle', 'legacy-user-role', 'legacy-notification-button', 'legacy-signout-button', 'legacy-sidebar-collapse', 'Assigned advisory notifications']) {
    assert.ok(app.includes(text), 'Missing legacy shell element: ' + text);
  }
  for (const style of ['.legacy-sidebar{', '.legacy-topbar{', '.legacy-kpi-grid{', '.legacy-watchlist-panel', '.legacy-chart-grid{', '.legacy-mobile-menu']) {
    assert.ok(styles.includes(style), 'Missing legacy shell style: ' + style);
  }
});


test('Latest Impact Findings expands to a status-bearing remediation audit history', () => {
  const app = read('frontend/src/App.jsx');
  const modules = read('frontend/src/ModulePages.jsx');
  const server = read('src/server.js');
  assert.ok(app.includes('toggleFindingHistory(row)'));
  assert.ok(app.includes('api("/api/remediation/history?resultId="'));
  assert.ok(app.includes('Remediation audit history ·'));
  assert.ok(app.includes('Component status'));
  assert.ok(app.includes('componentStatus.summaryText'));
  assert.ok(app.includes('Not recorded for this event'));
  assert.ok(modules.includes('audit-current-status'));
  assert.ok(modules.includes('Status: Not recorded for this event'));
  assert.ok(server.includes('previousStatus:before.status,status:r.status||\'Open\''));
});
