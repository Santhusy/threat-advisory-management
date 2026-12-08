'use strict';

const { readFrontendSource } = require('./helpers/application-source');
const { test } = require('node:test');
const assert = require('node:assert/strict');

const app = readFrontendSource('App.jsx');
const modules = readFrontendSource('ModulePages.jsx');

test('React Product Management contains Products and Product Inventory tabs', () => {
  assert.ok(app.includes('id: "products", label: "Product Management"'));
  assert.equal(app.includes('id: "inventory"'), false);
  assert.ok(modules.includes('function ProductManagementPage({ user, initialTab })'));
  assert.ok(modules.includes('>Product Management</button>'));
  assert.ok(modules.includes('>Product Inventory</button>'));
  assert.ok(modules.includes('<ProductsPage user={user} />'));
  assert.ok(modules.includes('<InventoryPage user={user} />'));
});

test('React Administration groups Team Management and User Management in one module', () => {
  assert.ok(app.includes('id: "administration"'));
  assert.ok(modules.includes('function AdministrationPage({ user'));
  assert.ok(modules.includes('initialTab'));
  assert.ok(modules.includes('title={tab === "teams" ? "Team Management"'));
  assert.ok(modules.includes('title={tab === "users" ? "User Management"'));
  assert.ok(modules.includes('Team Management'));
  assert.ok(modules.includes('User Management'));
});

test('Configurations remains a Super Admin-only React navigation destination', () => {
  assert.ok(app.includes('superAdmin: true'));
  assert.ok(modules.includes('const superAdmin = String(user?.role || "").toLowerCase() === "superadmin"'));
  assert.ok(modules.includes('title={tab === "settings" ? "Configurations"'));
  assert.ok(modules.includes('/api/admin/auth-config'));
});
