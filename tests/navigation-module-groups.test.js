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

test('Product Inventory no longer exposes CSV bulk upload or SBOM import', () => {
  const frontend = readFrontendSource();
  const server = readServerSource();
  assert.equal(frontend.includes('Bulk inventory upload'), false);
  assert.equal(frontend.includes('Upload and analyze'), false);
  assert.equal(frontend.includes('SBOM import'), false);
  assert.equal(frontend.includes('Preview SBOM'), false);
  assert.equal(frontend.includes('Import and analyze'), false);
  assert.equal(server.includes("u.pathname==='/api/inventory-upload'"), false);
  assert.equal(server.includes('parseCsv'), false);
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
