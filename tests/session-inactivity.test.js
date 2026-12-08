'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const net = require('node:net');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const wait = ms => new Promise(resolve => setTimeout(resolve, ms));

async function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const port = server.address().port;
      server.close(() => resolve(port));
    });
  });
}

async function startServer(port, dataDir) {
  const child = spawn(process.execPath, ['server.js'], {
    cwd: process.cwd(),
    env: {
      ...process.env,
      PORT: String(port),
      HOST: '127.0.0.1',
      DATA_DIR: dataDir,
      DATABASE_URL: '',
      INITIAL_ADMIN_SETUP_TOKEN: 'session-idle-test-token',
      SESSION_TTL_DAYS: '7',
      SESSION_IDLE_TIMEOUT_MS: '1200',
      SESSION_ACTIVITY_GRACE_MS: '100',
      GOOGLE_CLIENT_ID: '',
      GOOGLE_CLIENT_SECRET: '',
      GOOGLE_ALLOWED_DOMAINS: '',
      GOOGLE_REDIRECT_URI: '',
      SMTP_HOST: '',
      SMTP_FROM: ''
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });

  let logs = '';
  child.stdout.on('data', chunk => { logs += chunk; });
  child.stderr.on('data', chunk => { logs += chunk; });
  const base = 'http://127.0.0.1:' + port;
  let ready = false;

  for (let attempt = 0; attempt < 100; attempt += 1) {
    if (child.exitCode !== null) throw new Error('App exited: ' + logs);
    try {
      const response = await fetch(base + '/api/setup-status');
      if (response.ok) {
        ready = true;
        break;
      }
    } catch {
      // Server is still starting.
    }
    await wait(100);
  }

  if (!ready) {
    child.kill();
    throw new Error('App did not start: ' + logs);
  }
  return { child, base };
}

async function stopServer(child) {
  if (!child || child.exitCode !== null) return;
  child.kill();
  await Promise.race([
    new Promise(resolve => child.once('exit', resolve)),
    wait(3000)
  ]);
}

async function request(base, endpoint, body, token, method = 'POST') {
  const headers = { 'content-type': 'application/json' };
  if (token) headers.authorization = 'Bearer ' + token;
  return fetch(base + endpoint, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body)
  });
}

test('session activity refreshes the idle window and inactive sessions are rejected', async () => {
  const port = await freePort();
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'threavise-session-idle-'));
  let app;

  try {
    app = await startServer(port, dataDir);

    const setup = await request(app.base, '/api/setup', {
      username: 'idle-admin',
      password: 'IdleAdminPassword123!',
      displayName: 'Idle Admin',
      setupToken: 'session-idle-test-token'
    });
    assert.equal(setup.status, 200);
    const token = (await setup.json()).token;

    await wait(700);
    const heartbeat = await request(app.base, '/api/session/activity', {}, token);
    assert.equal(heartbeat.status, 200, 'authenticated user activity should refresh the session');

    await wait(700);
    const activeSession = await request(app.base, '/api/me', undefined, token, 'GET');
    assert.equal(activeSession.status, 200, 'recent activity should keep the session valid');

    await wait(700);
    const expiredSession = await request(app.base, '/api/me', undefined, token, 'GET');
    assert.equal(expiredSession.status, 401, 'session should expire after the idle window without another heartbeat');
  } finally {
    if (app) await stopServer(app.child);
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

test('React workspace contains the five-minute idle timer and cross-tab activity synchronization', () => {
  const app = fs.readFileSync(path.join(process.cwd(), 'frontend/src/App.jsx'), 'utf8');
  const legacy = fs.readFileSync(path.join(process.cwd(), 'src/public/js/01-application-core.js'), 'utf8');
  const legacyIdle = fs.readFileSync(path.join(process.cwd(), 'src/public/js/14-session-idle-timeout.js'), 'utf8');
  const legacyIndex = fs.readFileSync(path.join(process.cwd(), 'src/public/index.html'), 'utf8');
  const server = fs.readFileSync(path.join(process.cwd(), 'src/server.js'), 'utf8');

  assert.ok(app.includes('SESSION_IDLE_TIMEOUT_MS = 5 * 60 * 1000'));
  assert.ok(app.includes('pointermove'));
  assert.ok(app.includes('visibilitychange'));
  assert.ok(app.includes('addEventListener("storage", handleStorageActivity)'));
  assert.ok(app.includes('/api/session/activity'));
  assert.ok(app.includes('signed out automatically after 5 minutes of inactivity'));
  assert.ok(legacy.includes("new Event('threavise:login')"));
  assert.ok(legacy.includes("new Event('threavise:logout')"));
  assert.ok(legacyIdle.includes('IDLE_TIMEOUT_MS=5*60*1000'));
  assert.ok(legacyIdle.includes('/api/session/activity'));
  assert.ok(legacyIdle.includes('threavise:login'));
  assert.ok(legacyIndex.includes('/js/14-session-idle-timeout.js'));
  assert.ok(server.includes("u.pathname==='/api/session/activity'"));
  assert.ok(server.includes('SESSION_IDLE_TIMEOUT_MS+SESSION_ACTIVITY_GRACE_MS'));
});
