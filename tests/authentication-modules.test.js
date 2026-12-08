'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readCookie } = require('../src/auth/cookies');
const { readFrontendSource, readServerSource, readRouteSource } = require('./helpers/application-source');

const frontend = readFrontendSource();
const server = readServerSource();
const authRoutes = readRouteSource('authentication.js');

test('React Administration includes Super Admin authentication and email configuration', () => {
  assert.ok(frontend.includes('Google Workspace single sign-on'));
  assert.ok(frontend.includes('SMTP_HOST'));
  assert.ok(frontend.includes('SMTP_PORT'));
  assert.ok(frontend.includes('SMTP_FROM'));
  assert.ok(frontend.includes('GOOGLE_CLIENT_ID'));
  assert.ok(frontend.includes('GOOGLE_CLIENT_SECRET'));
  assert.ok(frontend.includes('/api/admin/auth-config'));
  assert.ok(frontend.includes('googleSsoEnabled'));
  assert.ok(frontend.includes('smtpPassword'));
});

test('React role navigation and API handlers retain administrator boundaries', () => {
  assert.ok(frontend.includes('id: "configurations"'));
  assert.ok(frontend.includes('superAdmin: true'));
  assert.ok(frontend.includes('aria-label="Team Management modules"'));
  assert.ok(frontend.includes('>User Management</button>'));
  assert.ok(server.includes("u.pathname==='/api/admin/auth-config'"));
  assert.ok(server.includes("a.user.role!=='superadmin'"));
  assert.ok(authRoutes.includes('handleAuthenticationRoute'));
});

test('Google OAuth always returns users to the single React application', () => {
  assert.ok(server.includes("const returnTo='/'"));
  assert.equal(server.includes("requestedReturn==='/legacy/'"), false);
  assert.equal(server.includes("stateRecord?.returnTo==='/legacy/'"), false);
  assert.ok(server.includes('/auth/google/callback'));
});

test('Google OAuth state cookie is read when other cookies precede it', () => {
  const req = { headers: { cookie: 'aic_session=platform-session; theme=dark; tas_oauth_state=state%2Btoken' } };
  assert.equal(readCookie(req, 'tas_oauth_state'), 'state+token');
});

test('cookie parser handles first, missing and malformed cookie values safely', () => {
  assert.equal(readCookie({ headers: { cookie: 'tas_oauth_state=first-value; other=value' } }, 'tas_oauth_state'), 'first-value');
  assert.equal(readCookie({ headers: { cookie: 'other=value' } }, 'tas_oauth_state'), '');
  assert.equal(readCookie({ headers: { cookie: 'other=value; tas_oauth_state=%E0%A4%A' } }, 'tas_oauth_state'), '%E0%A4%A');
});
