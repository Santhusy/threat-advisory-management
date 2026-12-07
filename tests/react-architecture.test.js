'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = process.cwd();
const read = file => fs.readFileSync(path.join(root, file), 'utf8');

test('React frontend is a separate production build served at /react/', () => {
  const frontendPackage = JSON.parse(read('frontend/package.json'));
  const viteConfig = read('frontend/vite.config.js');
  const server = read('src/server.js');
  const build = read('build.sh');

  assert.equal(frontendPackage.dependencies.react, '19.3.1');
  assert.equal(frontendPackage.dependencies['react-dom'], '19.3.1');
  assert.equal(frontendPackage.devDependencies.vite, '6.4.6');
  assert.ok(viteConfig.includes('base: "/react/"'));
  assert.ok(viteConfig.includes('outDir: "../public/react"'));
  assert.ok(server.includes("u.pathname==='/react'||u.pathname==='/react/'"));
  assert.ok(server.includes("'/react/index.html'"));
  assert.ok(build.includes('npm install --prefix frontend --include=dev'));
  assert.ok(build.includes('npm run build --prefix frontend'));
});

test('AIC-compatible Node deployments run the React production build and root route falls back safely', () => {
  const packageJson = JSON.parse(read('package.json'));
  const server = read('src/server.js');

  assert.equal(packageJson.scripts.build, 'bash build.sh');
  assert.ok(server.includes("const reactEntryRequest=u.pathname==='/'||u.pathname==='/react'||u.pathname==='/react/'"));
  assert.ok(server.includes('if(reactEntryRequest&&!fs.existsSync(file))'));
  assert.ok(server.includes("const legacyEntry=path.join(PUBLIC,'index.html')"));
});

test('React dashboard uses a bounded summary endpoint, not the full workspace response', () => {
  const app = read('frontend/src/App.jsx');
  const server = read('src/server.js');

  assert.ok(app.includes('api("/api/dashboard-summary"'));
  assert.equal(app.includes('api("/api/dashboard-data"'), false);
  assert.ok(app.includes('}, 60000)'));
  assert.ok(app.includes('document.visibilityState'));
  assert.ok(server.includes("u.pathname==='/api/dashboard-summary'"));
  assert.ok(server.includes('.slice(0,8).map(row=>({'));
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

test('Prisma Postgres is documented as the database provider without Neon-specific assumptions', () => {
  const readme = read('README.md');
  const store = read('src/storage/postgres-state-store.js');

  assert.ok(readme.includes('Prisma Postgres'));
  assert.ok(readme.includes('direct PostgreSQL connection string'));
  assert.ok(readme.includes('Remove or replace any previous Neon connection string'));
  assert.equal(/Neon/i.test(store), false);
  assert.ok(store.includes("|| 'postgres'"));
});

test('React is the default workspace and the legacy interface remains available', () => {
  const app = read('frontend/src/App.jsx');
  const modules = read('frontend/src/ModulePages.jsx');
  const frontendReadme = read('frontend/README.md');
  const server = read('src/server.js');

  assert.ok(app.includes('href="/legacy/"'));
  assert.ok(app.includes('href="/auth/google?returnTo=/"'));
  assert.ok(server.includes("u.pathname==='/'||u.pathname==='/react'||u.pathname==='/react/'"));
  assert.ok(server.includes("u.pathname==='/legacy'||u.pathname==='/legacy/'"));
  assert.ok(app.includes('<ModulePage pageId={activePage} user={user} />'));
  for (const page of ['ProductsPage', 'InventoryPage', 'ThreatIntelligencePage', 'ImpactResultsPage', 'RemediationPage', 'ReportsPage', 'AdministrationPage']) assert.ok(modules.includes('function ' + page));
  assert.ok(modules.includes('/api/remediation/history'));
  assert.ok(server.includes("u.pathname==='/api/remediation/history'"));
  assert.ok(app.includes('/api/password/forgot'));
  assert.ok(app.includes('/api/password/reset'));
  assert.ok(server.includes("requestedReturn==='/legacy/'?'/legacy/':requestedReturn==='/react/'?'/react/':'/'"));
  assert.ok(server.includes("stateRecord?.returnTo==='/legacy/'?'/legacy/':stateRecord?.returnTo==='/react/'?'/react/':'/'"));
  assert.ok(frontendReadme.includes('previous interface remains available at `/legacy/`'));
  assert.ok(frontendReadme.includes('No database reset or data migration'));
});
