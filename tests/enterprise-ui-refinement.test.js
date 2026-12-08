'use strict';

const { readFrontendSource, readStyles } = require('./helpers/application-source');
const test = require('node:test');
const assert = require('node:assert/strict');

const app = readFrontendSource('App.jsx');
const modules = readFrontendSource('ModulePages.jsx');
const styles = readStyles();

test('React design system uses consistent layout, tables, forms and responsive breakpoints', () => {
  for (const marker of [
    '.app-shell', '.legacy-sidebar{', '.legacy-topbar{', '.legacy-kpi-grid{',
    '.legacy-watchlist-panel', '.legacy-chart-grid{', '.legacy-mobile-menu',
    '.module-card', '.reports-page', 'prefers-reduced-motion'
  ]) assert.ok(styles.includes(marker), 'Missing React design style: ' + marker);
});

test('React login and workspace retain the Threavise product identity', () => {
  assert.ok(app.includes('Threavise'));
  assert.ok(app.includes('SECURITY INTELLIGENCE'));
  assert.ok(app.includes('Beyond Detection'));
  assert.ok(app.includes('/threavise-logo.webp'));
  assert.ok(modules.includes('function AdministrationPage({ user'));
});

test('React shell retains responsive navigation, role controls and module navigation', () => {
  for (const marker of ['appSidebar', 'mobileNavOpen', 'sidebarCollapsed', 'NAV_ITEMS', 'activePage']) {
    assert.ok(app.includes(marker), 'Missing React shell behavior: ' + marker);
  }
  assert.ok(styles.includes('@media(max-width:950px)'));
  assert.ok(styles.includes('@media(prefers-reduced-motion:reduce)'));
});
