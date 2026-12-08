'use strict';

const { readFrontendSource, readServerSource, readServiceSource } = require('./helpers/application-source');
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');

test('React API transport retains the session token on transient network and server failures', () => {
  const api = fs.readFileSync('frontend/src/api.js', 'utf8');
  const app = fs.readFileSync('frontend/src/App.jsx', 'utf8');
  assert.ok(api.includes('window.localStorage.getItem(TOKEN_KEY)'));
  assert.ok(api.includes('if (token) headers.authorization = "Bearer " + token'));
  assert.ok(api.includes('credentials: "same-origin"'));
  assert.ok(api.includes('if (!response.ok)'));
  const requestImplementation = api.slice(0, api.indexOf('export function saveToken'));
  assert.equal(requestImplementation.includes('clearToken'), false, 'transient API failures must not clear the session token');
  assert.ok(api.includes('export function clearToken()'), 'explicit logout must retain a dedicated token-clearing helper');
  assert.ok(app.includes('clearToken()'));
  assert.ok(app.includes('api("/api/session/activity"'));
});

test('React refresh keeps the saved session on transient validation failures and defers expiry to the server', () => {
  const app = fs.readFileSync('frontend/src/App.jsx', 'utf8');
  const bootstrap = app.slice(app.indexOf('async function bootstrap()'), app.indexOf('    bootstrap();'));
  assert.ok(bootstrap.includes('const identity = await api("/api/me")'));
  assert.ok(bootstrap.includes('error.status === 401'));
  assert.ok(bootstrap.includes('setBootFailure(true)'));
  assert.ok(bootstrap.includes('setBootError(error.message || "Unable to validate the saved session.")'));
  assert.equal(bootstrap.includes('Date.now() - lastActivityAt >= SESSION_IDLE_TIMEOUT_MS'), false);
  assert.equal(bootstrap.includes('clearToken();'), true, 'only the explicit unauthorized-session branch clears the token');
  assert.ok(app.includes('if (bootFailure) return <SessionRecoveryState detail={bootError} />'));
  assert.ok(app.includes('Retry connection'));
  assert.ok(app.includes('api("/api/session/activity"'));
});

test('React feed and inventory-analysis status use the API client and EPSS refresh remains locally bounded', () => {
  const frontend = readFrontendSource();
  const server = readServerSource();
  const feedIngestion = readServiceSource('feed-ingestion.js');
  const start = feedIngestion.indexOf('async function syncEpssScores(force=true){');
  const end = feedIngestion.indexOf('\nfunction markSource(', start);
  assert.ok(start >= 0 && end > start);
  const sync = feedIngestion.slice(start, end);
  assert.ok(frontend.includes('api("/api/feeds/status"'));
  assert.ok(frontend.includes('api("/api/inventory-analysis-status?ids="'));
  assert.ok(feedIngestion.includes("async function fetchEpssBatch(batch"));
  assert.ok(feedIngestion.includes('batch.join'));
  assert.ok(feedIngestion.includes('AbortSignal.timeout(60000)'));
  assert.equal(sync.includes('gunzipSync'), false);
  assert.equal(sync.includes('arrayBuffer()'), false);
  for (const marker of ['signal:AbortSignal.timeout(30000)', 'Fetching NVD published vulnerabilities', 'FIRST EPSS:']) {
    assert.ok(server.includes(marker), 'Missing bounded refresh behavior: ' + marker);
  }
});
