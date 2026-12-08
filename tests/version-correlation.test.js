'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { verCmp, assess, wildcardMatch } = require('../src/domain/versioning');
const { impactIdentityKeys, impactIdentityMatch } = require('../src/services/impact-scanner');

test('semantic version comparison handles numeric segments, prereleases and build metadata', () => {
  assert.equal(verCmp('v3.0.10', '3.0.9'), 1);
  assert.equal(verCmp('1.2.0', '1.2'), 0);
  assert.equal(verCmp('2.0', '2.1'), -1);
  assert.equal(verCmp('1.0.0-rc.2', '1.0.0-rc.10'), -1);
  assert.equal(verCmp('1.0.0-beta', '1.0.0'), -1);
  assert.equal(verCmp('1.0.0+build.1', '1.0.0+build.2'), 0);
});

test('version assessment handles inclusive and exclusive vendor ranges', () => {
  assert.equal(assess({ affected: '>=1.0 <2.0' }, { version: '1.9.9' }).verdict, 'IMPACTED');
  assert.equal(assess({ affected: '>=1.0 <2.0' }, { version: '2.0.0' }).verdict, 'NOT AFFECTED');
  assert.equal(assess({ affected: '>1.0 <=2.0' }, { version: '1.0' }).verdict, 'NOT AFFECTED');
  assert.equal(assess({ affected: '>1.0 <=2.0' }, { version: '2.0' }).verdict, 'IMPACTED');
});

test('version assessment supports wildcard version families without guessing missing versions', () => {
  assert.equal(wildcardMatch('1.2.9', '1.2.x'), true);
  assert.equal(wildcardMatch('1.3.0', '1.2.*'), false);
  assert.equal(assess({ affected: '=1.2.x' }, { version: '1.2.7' }).verdict, 'IMPACTED');
  assert.equal(assess({ affected: '=1.2.x' }, { version: '1.3.0' }).verdict, 'NOT AFFECTED');
  assert.equal(assess({ affected: '>=1.0 <2.0' }, {}).verdict, 'VERIFY MATCH');
});

test('partial identity matches remain likely impacted, not confirmed impacted', () => {
  assert.equal(assess({ affected: 'all' }, { version: '1.0' }, 'Partial').verdict, 'LIKELY IMPACTED');
  assert.equal(assess({ affected: 'all' }, { version: '1.0' }, 'Exact').verdict, 'IMPACTED');
});

test('PURL identity extraction retains namespace and decoded scoped package aliases', () => {
  const keys = impactIdentityKeys({ component: 'Angular Core', purl: 'pkg:npm/%40angular/core@17.0.0' }, value => String(value || '').trim().toLowerCase(), true);
  assert.ok(keys.includes('pkg:npm/%40angular/core@17.0.0'));
  assert.ok(keys.includes('@angular/core'));
  assert.ok(keys.includes('angular/core'));
  assert.ok(keys.includes('core'));
});

test('CPE 2.3 identity parsing preserves escaped separators in vendor and product fields', () => {
  const cpe = 'cpe:2.3:a:acme\\:labs:widget\\:core:1.0:*:*:*:*:*:*:*';
  const keys = impactIdentityKeys({ cpe }, value => String(value || '').trim().toLowerCase(), true);
  assert.ok(keys.includes('acme\\:labs widget\\:core'));
  assert.ok(keys.includes('acme\\:labs/widget\\:core'));
  assert.equal(impactIdentityMatch(
    { cpe: 'cpe:2.3:a:acme\\:labs:widget\\:core:1.0:*:*:*:*:*:*:*' },
    { cpe: 'cpe:2.3:a:acme\\:labs:widget\\:core:2.0:*:*:*:*:*:*:*' }
  ), 'Exact');
});

test('identity confidence distinguishes canonical identifiers from alias-only matches', () => {
  assert.equal(impactIdentityMatch({ component: 'OpenSSL' }, { component: 'OpenSSL' }), 'Exact');
  assert.equal(impactIdentityMatch({ vendor: 'Google', product: 'Chrome', component: 'Chrome', aliases: 'Google Chrome' }, { component: 'Google Chrome' }), 'Partial');
  assert.equal(impactIdentityMatch({ purl: 'pkg:npm/lodash@4.17.20' }, { purl: 'pkg:npm/lodash@4.17.21' }), 'Exact');
  assert.equal(impactIdentityMatch({ cpe: 'cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*' }, { cpe: 'cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*' }), 'Exact');
  assert.equal(impactIdentityMatch({ cpe: 'cpe:2.3:a:openssl:openssl:3.0.0:*:*:*:*:*:*:*' }, { cpe: 'cpe:2.3:a:openssl:openssl:3.0.1:*:*:*:*:*:*:*' }), 'Exact');
});
