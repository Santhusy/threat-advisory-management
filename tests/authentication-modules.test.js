'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readFrontendSource, readServerSource } = require('./helpers/application-source');
const app = readFrontendSource('App.jsx');
const modules = readFrontendSource('ModulePages.jsx');
const server = readServerSource();
const { readCookie } = require('../src/auth/cookies');

test('React Configurations contains Google Workspace and SMTP settings', () => {
  for (const value of [
    'Authentication and email', 'Google Workspace single sign-on',
    'Enable Google Workspace SSO', 'Google OAuth client ID',
    'Google OAuth callback URL', 'Google OAuth client secret',
    'SMTP email delivery', 'SMTP host', 'SMTP port', 'SMTP username',
    'SMTP password', 'Sender email', 'Send test email'
  ]) assert.ok(modules.includes(value), 'Missing React configuration field: ' + value);
  assert.ok(modules.includes('/api/admin/auth-config'));
  assert.ok(modules.includes('/api/admin/email-test'));
});

test('React Administration separates user, team and Super Admin settings views', () => {
  assert.ok(modules.includes('function AdministrationPage({ user'));
  assert.ok(modules.includes('title={tab === "settings" ? "Configurations"'));
  assert.ok(modules.includes('title={tab === "teams" ? "Team Management"'));
  assert.ok(modules.includes('title={tab === "users" ? "User Management"'));
  assert.ok(modules.includes('const superAdmin = String(user?.role || "").toLowerCase() === "superadmin"'));
  assert.ok(modules.includes('if (superAdmin) requests.push(api("/api/admin/auth-config"))'));
});

test('React login retains password reset and Google Workspace SSO entry points', () => {
  assert.ok(app.includes('/api/password/forgot'));
  assert.ok(app.includes('/api/password/reset'));
  assert.ok(app.includes('Forgot password?'));
  assert.ok(app.includes('/auth/google?returnTo=/'));
});

test('Google OAuth state cookie is read when other cookies precede it', () => {
  const req = { headers: { cookie: 'aic_session=platform-session; theme=dark; tas_oauth_state=state%2Btoken' } };
  assert.equal(readCookie(req, 'tas_oauth_state'), 'state+token');
});
test('cookie parser handles first, missing and malformed cookie values safely', () => {
  assert.equal(readCookie({ headers: { cookie: 'tas_oauth_state=first-value; other=value' } }, 'tas_oauth_state'), 'first-value');
  assert.equal(readCookie({ headers: { cookie: 'other=value' } }, 'tas_oauth_state'), '');
  assert.equal(readCookie({ headers: { cookie: 'other=value; tas_oauth_state=%E0%A4%A' } }, 'tas_oauth_state'), '%E0%A4%A');
  assert.ok(server.includes('tas_oauth_state'));
});
