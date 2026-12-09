'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = process.cwd();
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const build = read('build.sh');
const packageJson = JSON.parse(read('package.json'));
const server = read('src/server.js');
const vite = read('frontend/vite.config.js');
const { resolvePublicDirectory } = require('../src/http/public-directory');

test('production build compiles the React frontend into the single public directory', () => {
  assert.equal(packageJson.scripts.build, 'bash build.sh');
  assert.ok(build.includes('rm -rf public'));
  assert.ok(build.includes('npm ci --omit=dev'));
  assert.ok(build.includes('npm install --prefix frontend --include=dev'));
  assert.ok(build.includes('npm run build --prefix frontend'));
  assert.ok(build.includes('test -f public/index.html'));
  assert.ok(vite.includes('base: "/"'));
  assert.ok(vite.includes('outDir: "../public"'));
  assert.ok(build.includes('TREAVISE_SCAN_TEST_MODE=1 npm test'));
  assert.doesNotMatch(build, /src\/public|cp -a/);
});

test('React is the only tracked browser application', () => {
  for (const file of [
    'frontend/index.html',
    'frontend/src/main.jsx',
    'frontend/src/App.jsx',
    'frontend/src/ModulePages.jsx',
    'frontend/src/api.js',
    'frontend/src/styles.css',
    'frontend/public/threavise-logo.webp'
  ]) assert.ok(fs.existsSync(path.join(root, file)), 'Missing React source: ' + file);
  assert.equal(fs.existsSync(path.join(root, 'src/public')), false, 'the legacy frontend source directory must be removed');
  assert.ok(read('.gitignore').split('\n').some(line => line.trim() === '/public/'), 'the generated production directory must remain untracked');
});

test('Node server uses generated public assets and contains no legacy UI fallback', () => {
  assert.ok(server.includes("const reactEntryRequest=u.pathname==='/'||u.pathname==='/react'||u.pathname==='/react/'"));
  assert.ok(server.includes("if(u.pathname==='/legacy'||u.pathname==='/legacy/')"));
  assert.ok(server.includes("location:'/'"));
  assert.equal(server.includes('legacyEntry'), false);
  assert.equal(server.includes("'/index.html':u.pathname"), true);
  assert.equal(server.includes("const returnTo='/'"), true);
});

test('static directory resolution never falls back to tracked source HTML', () => {
  const temporaryRoot = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'threavise-static-'));
  try {
    const source = path.join(temporaryRoot, 'src');
    fs.mkdirSync(path.join(source, 'public'), { recursive: true });
    fs.writeFileSync(path.join(source, 'public', 'index.html'), 'legacy');
    const generated = path.join(temporaryRoot, 'public');
    assert.equal(resolvePublicDirectory(temporaryRoot, source), generated);
    fs.mkdirSync(generated, { recursive: true });
    fs.writeFileSync(path.join(generated, 'index.html'), 'react');
    assert.equal(resolvePublicDirectory(temporaryRoot, source), generated);
  } finally {
    fs.rmSync(temporaryRoot, { recursive: true, force: true });
  }
});

test('backend remains split into focused modules and has a stable process entry point', () => {
  assert.ok(read('server.js').includes("require('./src/server')"));
  for (const file of [
    'src/auth/passwords.js', 'src/auth/cookies.js', 'src/domain/versioning.js',
    'src/http/csv.js', 'src/http/http-utils.js', 'src/integrations/advisory-parsers.js',
    'src/routes/authentication.js', 'src/routes/feeds.js', 'src/routes/reports.js',
    'src/routes/inventory.js', 'src/routes/remediation.js', 'src/routes/critical-advisories.js', 'src/services/feed-ingestion.js',
    'src/services/impact-scanner.js', 'src/services/inventory-impact-worker.js',
    'src/services/reporting.js', 'src/storage/postgres-state-store.js',
    'src/storage/relational-workspace-store.js'
  ]) assert.ok(fs.existsSync(path.join(root, file)), 'Missing backend module: ' + file);
});

test('Prisma Postgres remains the configured database provider', () => {
  const env = read('.env.example');
  const readme = read('README.md');
  const store = read('src/storage/postgres-state-store.js');
  assert.ok(env.includes('Prisma Postgres'));
  assert.ok(readme.includes('Prisma Postgres as its managed PostgreSQL database provider'));
  assert.ok(store.includes('process.env.DATABASE_URL'));
  assert.ok(store.includes("require('postgres')"));
  assert.equal(/Neon/i.test(env + readme + read('POSTGRESQL_MIGRATION.md')), false);
});
