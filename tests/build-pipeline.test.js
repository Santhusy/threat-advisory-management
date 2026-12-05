'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = process.cwd();
const buildScript = fs.readFileSync(path.join(root, 'build.sh'), 'utf8');
const packageJson = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));

test('every JavaScript transform invoked by the build exists in the repository', () => {
  const invoked = Array.from(buildScript.matchAll(/^node\s+([^\s]+\.js)\s*$/gm), match => match[1]);
  assert.ok(invoked.length > 0, 'build.sh should invoke JavaScript transformation scripts');

  for (const script of invoked) {
    if (script === '.patch-version-verification.js') {
      assert.ok(buildScript.includes('gzip -dc patch-version-verification.js.gz > .patch-version-verification.js'),
        'the compressed verification script must be expanded before execution');
      continue;
    }
    assert.ok(fs.existsSync(path.join(root, script)), 'Missing build step: ' + script);
  }
});

test('the same build transformation is not invoked twice consecutively', () => {
  const invoked = Array.from(buildScript.matchAll(/^node\s+([^\s]+\.js)\s*$/gm), match => match[1]);
  for (let index = 1; index < invoked.length; index += 1) {
    assert.notEqual(invoked[index], invoked[index - 1],
      'Duplicate consecutive build step: ' + invoked[index]);
  }
  assert.equal(invoked.filter(script => script === 'team-scoped-access-feed-status-watchlist-ui.js').length, 1);
});

test('package.json is the canonical source for app version and runtime dependencies', () => {
  assert.equal(packageJson.name, 'threavise-security-intelligence');
  assert.equal(packageJson.version, '5.0.0');
  assert.equal(packageJson.dependencies['google-auth-library'], '^9.15.1');
  assert.equal(packageJson.dependencies.nodemailer, '^7.0.7');
});

test('build transforms do not overwrite the canonical application version', () => {
  const transforms = [
    'harden-for-hosting.js',
    'team-remediation-ownership.js',
    'inventory-auto-update.js',
    'remediation-workflow-fix.js',
    'team-impact-comparison-chart.js',
    'feed-refresh-and-page-live-update.js',
    'set-feed-refresh-15m.js',
    'hybrid-auth-superadmin.js',
    'threavise-premium-ui.js'
  ];

  for (const filename of transforms) {
    const source = fs.readFileSync(path.join(root, filename), 'utf8');
    assert.doesNotMatch(source, /(?:pkg|package|manifest)\.version\s*=/,
      filename + ' must not change package.json version during a build');
  }
});

test('build preserves the repository package manifest after extracting the source archive', () => {
  const archiveCopy = buildScript.indexOf('cp -a .app-unpack/work479/. .');
  const manifestBackup = buildScript.indexOf('cp package.json "$PACKAGE_MANIFEST"');
  const manifestRestore = buildScript.indexOf('cp "$PACKAGE_MANIFEST" package.json');
  assert.ok(manifestBackup >= 0 && manifestBackup < archiveCopy,
    'the repository manifest must be backed up before extraction');
  assert.ok(manifestRestore > archiveCopy,
    'the repository manifest must be restored after the archive is copied');
  const finalTransform = buildScript.lastIndexOf('node reports-module.js');
  const finalManifestRestore = buildScript.lastIndexOf('cp "$PACKAGE_MANIFEST" package.json');
  assert.ok(finalManifestRestore > finalTransform,
    'the canonical manifest must be restored after all legacy transforms finish');
});

test('runtime dependency installation happens after source transformations', () => {
  const installStep = buildScript.lastIndexOf('npm install --omit=dev');
  const finalTransform = buildScript.lastIndexOf('node reports-module.js');
  assert.ok(finalTransform >= 0, 'Reports transform must remain in the build pipeline');
  assert.ok(installStep > finalTransform, 'dependencies must be installed after transforms finish');
});
