'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');

const html = fs.readFileSync('public/index.html', 'utf8');

test('enterprise design system is applied to the generated application', () => {
  for (const marker of [
    'threavise-enterprise-ui-v1',
    'id="threavise-enterprise-design-system"',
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
  ]) {
    assert.ok(html.includes(marker), 'missing enterprise UI refinement: ' + marker);
  }
});

test('redesign removes the decorative welcome banner but retains product identity', () => {
  assert.ok(!html.includes('class="threavise-welcome"'));
  assert.ok(!html.includes('id="threavise-personalized-welcome"'));
  assert.ok(html.includes('threavise-sidebar-brand'));
  assert.ok(html.includes('threavise-login-brand'));
  assert.ok(html.includes('<title>Threavise | Security Intelligence</title>'));
});

test('redesign preserves application navigation and inventory controls', () => {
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
  ]) {
    assert.ok(html.includes(marker), 'existing application element missing after redesign: ' + marker);
  }
});
