'use strict';

const { readFrontendSource, readStyles, readMarkup } = require('./helpers/application-source');
const test = require('node:test');
const assert = require('node:assert/strict');

const app = readFrontendSource();
const styles = readStyles();
const markup = readMarkup();

test('React uses the consolidated Threavise responsive design system', () => {
  for (const marker of [
    'linear-gradient(180deg,#101b31 0%,#172744 100%)',
    'font-family:"Segoe UI",Arial,sans-serif;',
    '.legacy-sidebar{', '.legacy-topbar{', '.legacy-kpi-grid{',
    '.reports-trend-chart', '.audit-timeline', '@media(max-width:950px)',
    'prefers-reduced-motion'
  ]) assert.ok(styles.includes(marker), 'Missing React style: ' + marker);
});

test('React keeps the application branding and avoids a transient welcome overlay', () => {
  assert.ok(markup.includes('<title>Threavise | Security Intelligence</title>'));
  assert.ok(app.includes('Threavise'));
  assert.ok(app.includes('Beyond Detection'));
  assert.equal(app.includes('threavise-welcome'), false);
  assert.equal(app.includes('threavise-personalized-welcome'), false);
});

test('React shell exposes responsive navigation, page modules and access-aware routes', () => {
  for (const marker of [
    'appSidebar', 'mobileNavOpen', 'sidebarCollapsed',
    'id: "products"', 'id: "results"', 'id: "reports"',
    'id: "configurations"', 'aria-label="Team Management modules"',
    'function ProductManagementPage', 'function InventoryPage',
    'function ReportsPage', 'function AdministrationPage'
  ]) assert.ok(app.includes(marker), 'Missing React application structure: ' + marker);
});
