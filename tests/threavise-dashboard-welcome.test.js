'use strict';
const { readFrontendSource, readStyles } = require('./helpers/application-source');
const { test } = require('node:test');
const assert = require('node:assert/strict');

const html = readFrontendSource();
const styles = readStyles();

test('dashboard stays focused without a transient welcome banner while retaining Threavise branding', () => {
  assert.ok(!html.includes('class="threavise-welcome"'));
  assert.ok(!html.includes('threavise-dashboard-welcome-styles'));
  assert.ok(!html.includes('id="threavise-personalized-welcome"'));
  assert.ok(html.includes('threavise-sidebar-brand'));
  assert.ok(html.includes('threavise-login-brand'));
  assert.ok(html.includes('<title>Threavise | Security Intelligence</title>'));
  assert.ok(html.includes('Beyond Detection'));
});

test('enterprise workspace styling uses neutral surfaces and consistent compact controls', () => {
  for (const marker of [
    'threavise-enterprise-ui-v1',
    '--bg: #f5f7fa',
    'border-radius: 6px',
    '.tablewrap th',
    'input[type="checkbox"]',
    'width: 14px',
    'height: 14px',
    'accent-color: #2563eb',
    '.nav button.active',
    '.module-tab.active',
    'prefers-reduced-motion'
  ]) assert.ok(styles.includes(marker), 'missing enterprise UI refinement: ' + marker);
});

test('enterprise styling preserves navigation, mobile drawer and inventory controls', () => {
  for (const marker of [
    'id="appSidebar"',
    'id="mobileMenuToggle"',
    'id="mobileNavBackdrop"',
    'function page(p)',
    'function showModuleTab(parent,tab)',
    'id="invTable"',
    'id="productTable"',
    'id="teamTable"',
    'id="userTable"',
    'id="configurations"'
  ]) assert.ok(html.includes(marker), 'existing application element missing after redesign: ' + marker);
});
