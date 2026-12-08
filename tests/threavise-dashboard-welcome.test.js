'use strict';

const { readFrontendSource, readStyles, readMarkup } = require('./helpers/application-source');
const { test } = require('node:test');
const assert = require('node:assert/strict');

const app = readFrontendSource();
const styles = readStyles();
const markup = readMarkup();

test('React dashboard remains focused without a transient welcome overlay', () => {
  assert.equal(app.includes('class="threavise-welcome"'), false);
  assert.equal(app.includes('threavise-personalized-welcome'), false);
  assert.ok(app.includes('Security overview'));
  assert.ok(app.includes('Latest impact findings'));
  assert.ok(app.includes('High-risk CVE / EPSS watchlist'));
  assert.ok(markup.includes('<title>Threavise | Security Intelligence</title>'));
});

test('React workspace styling uses consistent surfaces, typography and accessible controls', () => {
  for (const marker of [
    'font-family:"Segoe UI",Arial,sans-serif;',
    'linear-gradient(180deg,#101b31 0%,#172744 100%)',
    '.content-card,.metric-card',
    '.primary-button,.secondary-button',
    'input[type="checkbox"]',
    'prefers-reduced-motion'
  ]) assert.ok(styles.includes(marker), 'Missing React design-system rule: ' + marker);
});

test('React navigation, module tabs and inventory controls remain available', () => {
  for (const marker of [
    'id: "products"', 'id: "results"', 'id: "feeds"',
    'id: "configurations"', 'aria-label="Team Management modules"',
    'function ProductManagementPage', 'function InventoryPage',
    'function ReportsPage', 'function AdministrationPage'
  ]) assert.ok(app.includes(marker), 'Missing React module element: ' + marker);
});


test('Dashboard removes System Health navigation and exposes accessible analytics filters', () => {
  assert.equal(app.includes('id: "system-health"'), false);
  assert.ok(app.includes('legacy-status-percent'));
  assert.ok(app.includes('aria-pressed={statusFilter === row.status}'));
  assert.ok(app.includes('aria-pressed={teamFilter === row.teamId}'));
  assert.ok(styles.includes('.legacy-dashboard .legacy-chart-grid'));
  assert.ok(styles.includes('html[data-theme="dark"] .legacy-dashboard .legacy-chart-grid'));
});
