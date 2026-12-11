'use strict';

const { readFrontendSource, readServerSource } = require('./helpers/application-source');
const { test } = require('node:test');
const assert = require('node:assert/strict');

const app = readFrontendSource();

test('Product Management integrates Products and Product Inventory as sections of one module', () => {
  assert.ok(app.includes('id: "products"'));
  assert.equal(app.includes('id: "inventory"'), false);
  assert.ok(app.includes('function ProductManagementPage({ user, initialTab })'));
  assert.ok(app.includes('>Products</button>'));
  assert.ok(app.includes('>Product Inventory</button>'));
  assert.ok(app.includes('<ProductsPage user={user} />'));
  assert.ok(app.includes('<InventoryPage user={user} />'));
});

test('Product Inventory CSV template button has a defined download handler', () => {
  assert.ok(app.includes('function downloadTemplate()'));
  assert.ok(app.includes('onClick={downloadTemplate}'));
  assert.ok(app.includes('product-inventory-template.csv'));
});

test('Team Management integrates Team and User Management as tabs', () => {
  assert.ok(app.includes('aria-label="Team Management modules"'));
  assert.ok(app.includes('>Team Management</button>'));
  assert.ok(app.includes('>User Management</button>'));
  assert.ok(app.includes('initialTab="teams"'));
  assert.ok(app.includes('initialTab="users"'));
});

test('Configurations is a distinct Super Admin-only navigation module', () => {
  assert.ok(app.includes('id: "configurations"'));
  assert.ok(app.includes('superAdmin: true'));
  assert.ok(app.includes('initialTab="settings"'));
});

test('React page routing uses module components instead of legacy DOM page controllers', () => {
  for (const marker of [
    '<ModulePage pageId={activePage} user={user} />',
    'case "products": return <ProductManagementPage user={user} />',
    'case "inventory": return <ProductManagementPage user={user} initialTab="inventory" />',
    'case "teams": return admin ? <AdministrationPage user={user} initialTab="teams" />'
  ]) assert.ok(app.includes(marker), 'Missing React module route: ' + marker);
});

test('Analyst Assistant is removed from navigation and React page routing', async () => {
  const frontend = readFrontendSource();
  const server = readServerSource();
  assert.equal(frontend.includes('id: "assistant"'), false);
  assert.equal(frontend.includes('Analyst Assistant'), false);
  assert.equal(frontend.includes('AnalystAssistantPage'), false);
  assert.equal(server.includes('/api/analyst-assistant/'), false);
  assert.equal(server.includes('createAnalystAssistantService'), false);
});


test('user navigation is compact and Validation Pending is no longer an action status', () => {
  const frontend = readFrontendSource();
  for (const marker of [
    'const RESULT_STATUSES = ["Open", "Acknowledged", "In Progress", "Patch Applied", "Not Affected"',
    '.legacy-workspace{grid-template-columns:252px minmax(0,1fr)}',
    '.legacy-primary-nav{gap:3px;margin-top:12px}',
    '.legacy-primary-nav .nav-item{min-height:39px',
    '.legacy-workspace.sidebar-collapsed{grid-template-columns:64px'
  ]) assert.ok(frontend.includes(marker), 'Missing compact navigation or status configuration: ' + marker);
  const modulePages = require("node:fs").readFileSync("frontend/src/ModulePages.jsx", "utf8");
  assert.ok(modulePages.includes('const RESULT_STATUSES = ["Open", "Acknowledged", "In Progress", "Patch Applied", "Not Affected"'),
    "Validation Pending is not a user-selectable action status");
  assert.ok(frontend.includes('Validation Pending'), 'component aggregation retains Validation Pending as an internal pending remediation state');
  assert.ok(frontend.includes('PENDING_STATUSES') || frontend.includes('pending.has(statusKey)'), 'pending remediation states are counted in the component aggregate');
});

test('legacy Validation Pending records are normalized to Patch Applied and cannot be re-submitted as a separate status', () => {
  const server = readServerSource();
  assert.ok(server.includes("b.status==='Patched'||b.status==='Validation Pending')b.status='Patch Applied'"));
  assert.ok(server.includes("if(r.status==='Patch Applied'&&inventoryReportVersion)"));
  assert.ok(server.includes("['Patched', 'Validation Pending'].includes(row.status)"));
});


test('sidebar navigation is compact and does not stretch menu rows across the viewport', () => {
  const frontend = readFrontendSource();
  assert.ok(frontend.includes('.legacy-primary-nav{flex:0 0 auto!important;align-content:start;align-items:start;grid-auto-rows:min-content'));
  assert.ok(frontend.includes('.legacy-primary-nav .nav-item{flex:0 0 auto!important;align-self:start;min-height:40px!important;height:40px!important'));
  assert.ok(frontend.includes('.legacy-notification-heading-actions .legacy-notification-clear'));
  assert.ok(frontend.includes('Clear all'));
  assert.ok(frontend.includes('api("/api/notifications/clear"'));
});
