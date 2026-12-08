'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = process.cwd();
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const build = read('build.sh');
const packageJson = JSON.parse(read('package.json'));
const server = read('src/server.js');
const frontend = read('frontend/src/App.jsx');
const modules = read('frontend/src/ModulePages.jsx');
const styles = read('frontend/src/styles.css');
const vite = read('frontend/vite.config.js');
const markup = read('frontend/index.html');
const { resolvePublicDirectory } = require('../src/http/public-directory');

test('root build produces the single React frontend and validates the backend', () => {
  assert.ok(build.includes('npm ci --omit=dev'));
  assert.ok(build.includes('npm install --prefix frontend --include=dev'));
  assert.ok(build.includes('npm run build --prefix frontend'));
  assert.ok(build.includes('node --check src/server.js'));
  assert.ok(build.includes('TREAVISE_SCAN_TEST_MODE=1 npm test'));
  assert.ok(build.includes('rm -rf public'));
  assert.equal(build.includes('src/public'), false);
  assert.equal(build.includes('cp -a'), false);
});

test('production manifest and entry point remain stable', () => {
  assert.equal(packageJson.name, 'threavise-security-intelligence');
  assert.equal(packageJson.version, '5.0.0');
  assert.equal(packageJson.scripts.start, 'node server.js');
  assert.equal(packageJson.scripts.build, 'bash build.sh');
  assert.ok(read('server.js').includes("require('./src/server')"));
});

test('backend is organized into focused domain, auth, HTTP, route, service and storage modules', () => {
  for (const modulePath of [
    './domain/versioning', './auth/passwords', './auth/user-serializer',
    './http/csv', './http/http-utils', './http/public-directory',
    './storage/postgres-state-store', './integrations/advisory-parsers',
    './routes/authentication', './routes/reports', './routes/advisory',
    './routes/inventory', './routes/remediation', './routes/feeds',
    './services/team-access', './services/advisory-rules',
    './services/feed-ingestion', './services/feed-refresh-scheduler',
    './services/impact-scanner', './services/impact-scan-scheduler',
    './services/inventory-impact-worker', './services/reporting'
  ]) assert.ok(server.includes("require('" + modulePath + "')"), 'Missing backend module: ' + modulePath);
});

test('root React build uses generated public assets and a stable root base path', () => {
  assert.equal(vite.includes('base: "/"'), true);
  assert.ok(vite.includes('outDir: "../public"'));
  assert.equal(vite.includes('outDir: "../public/react"'), false);
  assert.ok(markup.includes('<div id="root"></div>'));
  assert.ok(markup.includes('/src/main.jsx'));
  assert.ok(markup.includes('/threavise-logo.webp'));
  assert.ok(fs.existsSync(path.join(root, 'frontend/public/threavise-logo.webp')));
  assert.equal(resolvePublicDirectory(root), path.join(root, 'public'));
});

test('server serves the React root and retains only a React compatibility alias', () => {
  assert.ok(server.includes("u.pathname==='/'||u.pathname==='/react'||u.pathname==='/react/'"));
  assert.equal(server.includes("u.pathname==='/legacy'||u.pathname==='/legacy/'"), false);
  assert.equal(server.includes('legacyEntry'), false);
  assert.equal(server.includes("returnTo==='/legacy/'"), false);
});

test('legacy frontend source and duplicate output paths are absent', () => {
  for (const obsolete of [
    'src/public/index.html', 'src/public/css/app.css',
    'src/public/js/01-application-core.js',
    'src/public/js/01a-dashboard-render.js',
    'src/public/js/13-threavise-reports.js'
  ]) assert.equal(fs.existsSync(path.join(root, obsolete)), false, obsolete + ' must be removed');
  assert.equal(fs.existsSync(path.join(root, 'public/react')), false, 'the React app is not nested under a second frontend directory');
});

test('React pages retain core product workflows and responsive shell styling', () => {
  for (const feature of [
    'DashboardPage', 'High-risk CVE / EPSS watchlist', 'toggleFindingHistory',
    'Remediation audit history', 'function ProductManagementPage',
    'function InventoryPage', 'function ThreatIntelligencePage',
    'function RemediationPage', 'function ReportsPage', 'function AdministrationPage'
  ]) assert.ok(frontend.includes(feature) || modules.includes(feature), 'Missing React workflow: ' + feature);
  for (const style of ['.legacy-sidebar{', '.legacy-topbar{', '@media(max-width:950px)', 'prefers-reduced-motion']) {
    assert.ok(styles.includes(style), 'Missing React design style: ' + style);
  }
});
