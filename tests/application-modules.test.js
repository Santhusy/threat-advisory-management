'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { norm, verCmp, assess } = require('../src/domain/versioning');
const { csvEscape, csvBuffer, parseCsv } = require('../src/http/csv');
const { hash, verify, safeSecretEqual } = require('../src/auth/passwords');
const {
  cvesIn,
  severity,
  rangesV5,
  parseCve5,
  parseEuvdIds,
  normalizeRecord
} = require('../src/integrations/advisory-parsers');

test('versioning helpers normalize values and compare versions consistently', () => {
  assert.equal(norm('  OpenSSL  '), 'openssl');
  assert.equal(verCmp('v3.0.10', '3.0.9'), 1);
  assert.equal(verCmp('1.2.0', '1.2'), 0);
  assert.equal(verCmp('2.0', '2.1'), -1);
});

test('affected-version assessment distinguishes impacted and fixed versions', () => {
  const advisory = { affected: '>=1.0 <2.0', fixed: '2.0' };
  assert.equal(assess(advisory, { version: '1.5.0' }, 'Exact').verdict, 'IMPACTED');
  assert.equal(assess(advisory, { version: '2.0.0' }, 'Exact').verdict, 'NOT AFFECTED');
  assert.equal(assess({ affected: 'all', fixed: '' }, { version: '1.0.0' }, 'Partial').verdict, 'LIKELY IMPACTED');
});

test('CSV helpers escape, serialize and parse quoted rows', () => {
  assert.equal(csvEscape('value,with comma'), '"value,with comma"');
  const csv = csvBuffer([{ Component: 'Web, API', Version: '1.2.3' }, { Component: 'DB', Version: '4.5.6' }]).toString('utf8');
  assert.deepEqual(parseCsv(csv), [
    { Component: 'Web, API', Version: '1.2.3' },
    { Component: 'DB', Version: '4.5.6' }
  ]);
});

test('password helpers verify the matching password and compare secrets safely', () => {
  const passwordRecord = hash('Test-Password-123!');
  const userRecord = { salt: passwordRecord.salt, passwordHash: passwordRecord.hash };
  assert.equal(verify('Test-Password-123!', userRecord), true);
  assert.equal(verify('incorrect', userRecord), false);
  assert.equal(safeSecretEqual('token-a', 'token-a'), true);
  assert.equal(safeSecretEqual('token-a', 'token-b'), false);
  assert.equal(safeSecretEqual('', ''), false);
});

test('advisory parsers normalize CVE identifiers and severity', () => {
  assert.deepEqual(cvesIn('CVE-2026-12345 and cve-2026-12345; CVE-2025-9876'), ['CVE-2026-12345', 'CVE-2025-9876']);
  assert.deepEqual(parseEuvdIds([{ id: 'EUVD-1', aliases: ['CVE-2026-12345'] }, { cve: 'CVE-2025-9876' }]), ['CVE-2026-12345', 'CVE-2025-9876']);
  assert.equal(severity(9.8), 'Critical');
  assert.equal(severity(7.5), 'High');
  assert.equal(severity(5.2), 'Medium');
  assert.equal(severity(2.0), 'Low');
});

test('CVE 5 affected ranges and records are parsed without URL or network dependencies', () => {
  assert.deepEqual(rangesV5([{ status: 'affected', version: '1.0', lessThan: '2.0' }]), { affected: '>=1.0 <2.0', fixed: '2.0' });
  const parsed = parseCve5({
    cveMetadata: { state: 'PUBLISHED', cveId: 'CVE-2026-12345', datePublished: '2026-12-01' },
    containers: { cna: {
      descriptions: [{ lang: 'en', value: 'Example issue' }],
      metrics: [{ cvssV3_1: { baseScore: 9.1 } }],
      affected: [{ vendor: 'Example', product: 'Server', versions: [{ status: 'affected', version: '1.0', lessThan: '2.0' }] }],
      references: [{ url: 'https://example.test/advisory' }]
    } }
  });
  assert.equal(parsed.cve, 'CVE-2026-12345');
  assert.equal(parsed.severity, 'Critical');
  assert.equal(parsed.components[0].affected, '>=1.0 <2.0');
  assert.equal(normalizeRecord({ cvss: '7.5' }).severity, 'High');
});
