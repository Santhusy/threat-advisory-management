'use strict';

const { readFrontendSource, readStyles, readMarkup } = require('./helpers/application-source');
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');

const app = readFrontendSource();
const styles = readStyles();
const markup = readMarkup();

test('Threavise branding is applied consistently in the React application', () => {
  assert.match(markup, /<title>Threavise \| Security Intelligence<\/title>/);
  assert.ok(app.includes('Threavise'));
  assert.ok(app.includes('/threavise-logo.webp'));
  assert.ok(app.includes('Beyond Detection'));
  assert.ok(styles.includes('.brand-logo-image'));
  assert.equal(app.includes('Open legacy workspace'), false);
});

test('approved Threavise product logo is stored with React static assets', () => {
  const logo = fs.readFileSync('frontend/public/threavise-logo.webp');
  assert.equal(logo.toString('ascii', 0, 4), 'RIFF');
  assert.equal(logo.toString('ascii', 8, 12), 'WEBP');
  assert.equal(fs.existsSync('src/public/threavise-logo.webp'), false);
});

test('React design system preserves responsive navigation and accessible motion behavior', () => {
  for (const marker of [
    'legacy-sidebar', 'legacy-mobile-menu', 'legacy-mobile-backdrop',
    '@media(max-width:950px)', 'prefers-reduced-motion',
    '.brand-logo-image'
  ]) assert.ok(styles.includes(marker), 'Missing React design behavior: ' + marker);
  assert.ok(app.includes('mobileNavOpen'));
  assert.ok(app.includes('aria-label="Primary navigation"'));
});
