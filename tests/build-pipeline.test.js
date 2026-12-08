'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

const root = process.cwd();
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const buildScript = read('build.sh');
const packageJson = JSON.parse(read('package.json'));
const server = read('src/server.js');
const { resolvePublicDirectory } = require('../src/http/public-directory');
const markup = read('src/public/index.html');
const progressUi = read('src/public/js/02-shell-navigation.js');
const appCore = read('src/public/js/01-application-core.js');
const remediationUi = read('src/public/js/01d-advisory-remediation.js');
const feedStatusUi = read('src/public/js/08-global-feed-refresh-status-ui-v1.js');
const refreshCoordinator = read('src/public/js/11-threavise-operation-refresh-coordinator.js');
const appStyles = read('src/public/css/app.css');
const componentUi = read('src/public/js/01b-products-inventory.js');
const dashboardUi = read('src/public/js/01a-dashboard-render.js');
const feedIngestion = read('src/services/feed-ingestion.js');
const impactScanner = read('src/services/impact-scanner.js');
const relationalStore = read('src/storage/relational-workspace-store.js');
const postgresStore = read('src/storage/postgres-state-store.js');
const liveRefreshUi = read('src/public/js/04-dashboard-live-refresh-script.js');
const operationCoordinator = read('src/public/js/11-threavise-operation-refresh-coordinator.js');

test('build uses tracked source files and no longer extracts the embedded ZIP', () => {
  assert.ok(buildScript.includes('cp -a src/public/. public/'));
  assert.ok(buildScript.includes('npm ci --omit=dev'));
  assert.ok(fs.existsSync(path.join(root, 'package-lock.json')));
  assert.ok(buildScript.includes('node --check src/server.js'));
  assert.doesNotMatch(buildScript, /unzip|application-source\.zip|\.app-unpack/);
  assert.doesNotMatch(buildScript, /node (harden-for-hosting|reports-module|hybrid-auth-superadmin)\.js/);
});


test('obsolete ZIP source and root-level transformation chain have been removed', () => {
  const obsolete = [
    'application-source.zip.zip',
    'auth-config-backend.js',
    'auth-config-ui.js',
    'bulk-inventory-hardening.js',
    'configurations-auth-only.js',
    'coordinated-refresh-scan.js',
    'dashboard-team-filter-watchlist-pagination.js',
    'feed-refresh-and-page-live-update.js',
    'feed-refresh-hardening.js',
    'harden-for-hosting.js',
    'hybrid-auth-superadmin.js',
    'impact-email-notifications.js',
    'impact-scan-async-hardening.js',
    'impact-watchlist-scanner-refresh.js',
    'inventory-auto-update.js',
    'navigation-module-grouping.js',
    'patch-version-verification.js.gz',
    'remediation-audit-trail.js',
    'remediation-lifecycle-expand.js',
    'remediation-workflow-fix.js',
    'reports-module.js',
    'set-feed-refresh-15m.js',
    'team-impact-comparison-chart.js',
    'team-remediation-ownership.js',
    'team-scoped-access-feed-status-watchlist-ui.js',
    'threavise-dashboard-welcome.js',
    'threavise-premium-ui.js'
  ];

  for (const filename of obsolete) {
    assert.equal(fs.existsSync(path.join(root, filename)), false, filename + ' should not remain in the source-first repository');
  }
});

test('the root process entry point delegates to the modular server', () => {
  const entry = read('server.js');
  assert.ok(entry.includes("require('./src/server')"));
});

test('package.json remains the canonical application manifest', () => {
  assert.equal(packageJson.name, 'threavise-security-intelligence');
  assert.equal(packageJson.version, '5.0.0');
  assert.equal(packageJson.dependencies['google-auth-library'], '^9.15.1');
  assert.equal(packageJson.dependencies.nodemailer, '^7.0.7');
  assert.equal(packageJson.dependencies.postgres, '^3.4.10');
  assert.equal(packageJson.scripts.start, 'node server.js');
});

test('server imports focused domain, authentication, HTTP and feed modules', () => {
  for (const modulePath of [
    './domain/versioning',
    './auth/passwords',
    './auth/user-serializer',
    './http/csv',
    './http/http-utils',
    './http/public-directory',
    './storage/postgres-state-store',
    './integrations/advisory-parsers',
    './routes/authentication',
    './routes/reports',
    './routes/advisory',
    './routes/inventory',
    './routes/remediation',
    './routes/feeds',
    './services/team-access',
    './services/advisory-rules',
    './services/feed-ingestion',
    './services/feed-refresh-scheduler',
    './services/impact-scanner',
    './services/impact-scan-scheduler',
    './services/reporting'
  ]) {
    assert.ok(server.includes("require('" + modulePath + "')"), 'Missing module import: ' + modulePath);
  }
  for (const file of [
    'src/domain/versioning.js',
    'src/auth/passwords.js',
    'src/auth/user-serializer.js',
    'src/http/csv.js',
    'src/http/http-utils.js',
    'src/http/public-directory.js',
    'src/storage/postgres-state-store.js',
    'src/integrations/advisory-parsers.js',
    'src/routes/authentication.js',
    'src/routes/reports.js',
    'src/routes/advisory.js',
    'src/routes/inventory.js',
    'src/routes/remediation.js',
    'src/routes/feeds.js',
    'src/services/team-access.js',
    'src/services/advisory-rules.js',
    'src/services/feed-ingestion.js',
    'src/services/feed-refresh-scheduler.js',
    'src/services/impact-scanner.js',
    'src/services/impact-scan-scheduler.js',
    'src/services/inventory-impact-worker.js',
    'src/services/reporting.js'
  ]) assert.ok(fs.existsSync(path.join(root, file)), 'Missing module file: ' + file);
});

test('shared helpers have been removed from the server entry module', () => {
  for (const marker of [
    'function norm(x){',
    'function verCmp(a,b){',
    'function csvEscape(v){',
    'function parseCsv(text){',
    'function hash(pass,',
    'function cleanXml(x){',
    'function parseNvdItem(item){',
    'function send(res,status,obj'
  ]) assert.equal(server.includes(marker), false, 'Server should import rather than define ' + marker);
});

test('Neon persistence is initialized before the HTTP server begins listening', () => {
  assert.ok(server.includes("require('./storage/postgres-state-store')"));
  assert.ok(server.includes('process.env.DATABASE_URL'));
  assert.ok(server.includes('await initializeStorage()'));
  assert.ok(server.indexOf('await initializeStorage()') < server.indexOf("server.listen(PORT"));
  assert.ok(server.includes('pre-neon-json-backup'));
  assert.ok(server.includes('Database persistence is temporarily unavailable'));
});

test('server serves tracked frontend assets when generated public output is absent', () => {
  const temporaryRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'threavise-public-'));
  try {
    const sourceDirectory = path.join(temporaryRoot, 'src');
    const sourcePublic = path.join(sourceDirectory, 'public');
    fs.mkdirSync(sourcePublic, { recursive: true });
    fs.writeFileSync(path.join(sourcePublic, 'index.html'), '<html>source</html>');

    assert.equal(resolvePublicDirectory(temporaryRoot, sourceDirectory), sourcePublic);

    const generatedPublic = path.join(temporaryRoot, 'public');
    fs.mkdirSync(generatedPublic, { recursive: true });
    fs.writeFileSync(path.join(generatedPublic, 'index.html'), '<html>generated</html>');
    assert.equal(resolvePublicDirectory(temporaryRoot, sourceDirectory), generatedPublic);
  } finally {
    fs.rmSync(temporaryRoot, { recursive: true, force: true });
  }
});

test('application startup initializes the sign-in or first-admin setup form', () => {
  assert.match(appCore, /\nstart\(\);\s*$/);
  assert.ok(markup.includes('id="authFields"'));
});

test('frontend startup is registered once and protected product data is not requested before sign-in', () => {
  assert.ok(appCore.trimEnd().endsWith('start();'));
  assert.equal(remediationUi.trimEnd().endsWith('start();'), false);
  assert.equal(remediationUi.trimEnd().endsWith('renderProducts();'), false);
});

test('feed and scan status are polled by one shared coordinator', () => {
  assert.ok(feedStatusUi.includes("addEventListener('threavise:feed-status'"), 'feed banner should consume shared status events');
assert.equal(feedStatusUi.includes('setInterval'), false, 'feed banner must not create a second polling loop');
  assert.ok(refreshCoordinator.includes("dispatchEvent(new CustomEvent('threavise:feed-status'"), 'coordinator should publish feed status to the banner');
  assert.ok(refreshCoordinator.includes('setInterval(poll,4000)'), 'coordinator should use the consolidated four-second polling interval');
  assert.ok(refreshCoordinator.includes("addEventListener('threavise:login',poll)"), 'coordinator should refresh status immediately after login');
});

test('routine status polling stays quiet without a global sliding progress animation', () => {
  assert.ok(feedStatusUi.includes("headers['x-threavise-background']='1'"));
  assert.ok(progressUi.includes("headers.get('x-threavise-background')==='1'"));
  assert.ok(progressUi.includes("if(!/\\/api\\//.test(url)||background)return nativeFetch.apply(window,args)"));
  assert.equal(markup.includes('id="apiProgress"'), false);
  assert.doesNotMatch(progressUi, /apiProgress|progress\\.classList/);
  assert.doesNotMatch(appStyles, /#apiProgress|api-progress/);
});

test('inventory component changes are queued for automatic asynchronous impact analysis', () => {
  const postStart = server.indexOf("if(req.method==='POST'&&u.pathname==='/api/inventory-items')");
  const putStart = server.indexOf("if(req.method==='PUT'&&u.pathname.startsWith('/api/inventory-items/'))");
  const deleteStart = server.indexOf("if(req.method==='DELETE'&&u.pathname.startsWith('/api/inventory-items/'))");
  const dataStart = server.indexOf("if(req.method==='GET'&&u.pathname==='/api/data')");
  assert.ok(postStart >= 0 && putStart > postStart && deleteStart > putStart && dataStart > deleteStart);
  const routes = server.slice(postStart, dataStart);
  assert.ok(routes.includes("persistInventoryAndQueueImpact(added,'inventory-add')"));
  assert.ok(routes.includes("persistInventoryAndQueueImpact([item],'inventory-update')"));
  assert.ok(server.includes("u.pathname==='/api/inventory-analysis-status'"));
  assert.ok(componentUi.includes('async function monitorInventoryImpactJobs(componentIds)'));
  assert.ok(componentUi.includes("const query='/api/inventory-analysis-status?ids='"));
  assert.ok(componentUi.includes('applyInventorySaveResult(result)'));
  assert.equal(markup.includes('id="runInventoryImpactScan"'), false);
});
test('frontend markup loads its stylesheet and JavaScript as external assets', () => {
  assert.ok(markup.includes('<link rel="stylesheet" href="/css/app.css">'));
  const scriptPaths = [...markup.matchAll(/<script\b[^>]*src="(\/js\/[^"]+\.js)"[^>]*><\/script>/g)].map(match => match[1]);
  assert.equal(scriptPaths.length, 19, 'All active feature scripts should remain as ordered external scripts');
  assert.ok(scriptPaths.includes('/js/14-session-idle-timeout.js'), 'Legacy idle timeout monitor must remain an ordered external script');
  assert.ok(scriptPaths.includes('/js/13-threavise-reports.js'), 'Reports client must remain an ordered external script');
  assert.equal(scriptPaths.includes('/js/13-threavise-personalized-welcome.js'), false, 'Removed welcome-only script must not be loaded');
  assert.deepEqual(scriptPaths.slice(0, 6), [
    '/js/00-theme-preload.js',
    '/js/01-application-core.js',
    '/js/01a-dashboard-render.js',
    '/js/01b-products-inventory.js',
    '/js/01c-threat-intelligence.js',
    '/js/01d-advisory-remediation.js'
  ]);
  for (const asset of scriptPaths) {
    assert.ok(fs.existsSync(path.join(root, 'src/public', asset.replace(/^\//, ''))), 'Missing frontend asset: ' + asset);
  }
  assert.ok(fs.existsSync(path.join(root, 'src/public/css/app.css')));
  for (const feature of [
    '01a-dashboard-render.js',
    '01b-products-inventory.js',
    '01c-threat-intelligence.js',
    '01d-advisory-remediation.js'
  ]) assert.ok(scriptPaths.includes('/js/' + feature), 'Missing feature script: ' + feature);
});

test('all extracted frontend JavaScript files pass through build syntax validation', () => {
  assert.ok(buildScript.includes("find src -type f -name '*.js'"));
  assert.ok(buildScript.includes('node --check "$asset"'));
});

test('build copies source assets before dependency installation and tests', () => {
  const copy = buildScript.indexOf('cp -a src/public/. public/');
  const install = buildScript.indexOf('npm ci --omit=dev');
  const tests = buildScript.indexOf('npm test');
  assert.ok(copy >= 0 && install > copy && tests > install);
});

test('frontend feature scripts remain small enough to review independently', () => {
  const names = [
    '01-application-core.js',
    '01a-dashboard-render.js',
    '01b-products-inventory.js',
    '01c-threat-intelligence.js',
    '01d-advisory-remediation.js'
  ];
  for (const name of names) {
    const size = fs.statSync(path.join(root, 'src/public/js', name)).size;
    assert.ok(size < 25000, name + ' should remain below 25 KB');
  }
});


test('inventory analysis polling reads shared PostgreSQL status and avoids redundant table redraws', () => {
  const relationalStore = read('src/storage/relational-workspace-store.js');
  const postgresStore = read('src/storage/postgres-state-store.js');

  assert.ok(relationalStore.includes('async function getInventoryAnalysisStatus'));
  assert.ok(postgresStore.includes('relationalWorkspaceStore.getInventoryAnalysisStatus(sql, options)'));
  assert.ok(server.includes('postgresStateStore.getInventoryAnalysisStatus'));
  assert.ok(server.includes('Read analysis state from PostgreSQL'));
  assert.ok(componentUi.includes('const snapshotChanged=nextSnapshotKey!==lastSnapshotKey'));
  assert.ok(componentUi.includes('if(snapshotChanged){'));
  assert.ok(componentUi.includes('Avoid rebuilding the tables on every two-second poll'));
});


test('feed refresh reconciles stale advisory data only after successful source fetches and preserves inventory', () => {
  assert.ok(feedIngestion.includes('function reconcileAdvisoryRetention'));
  assert.ok(feedIngestion.includes('enabledSources:enabledCoreSources'));
  assert.ok(feedIngestion.includes('successfulSources:successfulCoreSources'));
  assert.ok(feedIngestion.includes('kevIds:kevCatalogIds'));
  assert.ok(feedIngestion.includes('euvdIds:euvdSet'));
  assert.ok(feedIngestion.includes('Retention cleanup skipped'));
  assert.ok(feedIngestion.includes('await flushPersistence()'));
  assert.ok(feedIngestion.includes('removed:retention.removedAdvisories||0'));
  assert.ok(!feedIngestion.includes('db.inventory=db.inventory.filter'));
});

test('inventory rows are not deleted by collection snapshot reconciliation', () => {
  const inventoryWriter = relationalStore.slice(
    relationalStore.indexOf('async function upsertInventory'),
    relationalStore.indexOf('async function upsertAdvisories')
  );
  assert.ok(inventoryWriter.includes('must never infer deletion from a missing item'));
  assert.equal(inventoryWriter.includes('DELETE FROM threavise_inventory_components'), false);
  assert.ok(postgresStore.includes('async function deleteInventoryItems'));
  assert.ok(server.includes('await postgresStateStore.deleteInventoryItems([id])'));
});

test('impact scan completion waits for durable result persistence', () => {
  assert.ok(impactScanner.includes('flushPersistence, processImpactEmailOutbox'));
  assert.ok(impactScanner.includes("if(typeof flushPersistence==='function')await flushPersistence()"));
});

test('routine page refresh uses lightweight revision checks and module-specific data APIs', () => {
  assert.ok(server.includes("u.pathname==='/api/workspace/revision'"));
  assert.ok(postgresStore.includes('relationalWorkspaceStore.getWorkspaceUpdatedAt(sql)'));
  assert.ok(liveRefreshUi.includes("feedSafeApiRequest('/api/workspace/revision')"));
  assert.ok(liveRefreshUi.includes('window.refreshVisibleModuleData=refreshVisibleModuleData'));
  assert.ok(liveRefreshUi.includes("if(pageId==='dashboard')"));
  assert.ok(operationCoordinator.includes("scan.status==='Queued'"));
  assert.ok(operationCoordinator.includes('window.refreshVisibleModuleData()'));
});

test('administrator module data is loaded when opened instead of blocking sign-in boot', () => {
  const bootStart = appCore.indexOf('async function boot(profile)');
  const bootEnd = appCore.indexOf('function canEdit()', bootStart);
  const boot = appCore.slice(bootStart, bootEnd);
  assert.equal(boot.includes('Promise.allSettled(jobs.map(fn=>fn()))'), false);
  assert.ok(boot.includes('window.__threaviseKnownWorkspaceRevision'));
});


test('dashboard startup uses compact records and does not download inventory detail rows', () => {
  assert.ok(server.includes("u.pathname==='/api/dashboard-data'"));
  assert.ok(server.includes('inventoryCount:(dashboard.inventory||[]).length'));
  assert.ok(server.includes("const advisoryFields="));
  assert.ok(server.includes("const resultFields="));
  assert.ok(appCore.includes("api('/api/dashboard-data')"));
  assert.ok(appCore.includes('async function refreshDashboardData()'));
  assert.ok(dashboardUi.includes('Number(db.inventoryCount??db.inventory.length)'));
});
