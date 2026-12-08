'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { parseSbomDocument, summarizeAttackSurface, extractAttackTechniques } = require('../src/services/sbom');

test('CycloneDX SBOM parser extracts package identity and preserves unknown exposure', () => {
  const parsed = parseSbomDocument({
    bomFormat: 'CycloneDX', specVersion: '1.6', serialNumber: 'urn:uuid:test',
    metadata: { component: { name: 'Payments API', version: '2.0' } },
    components: [
      { type: 'library', name: 'express', version: '4.18.2', purl: 'pkg:npm/express@4.18.2', cpe: 'cpe:2.3:a:expressjs:express:4.18.2:*:*:*:*:*:*:*', hashes: [{ alg: 'SHA-256', content: 'a'.repeat(64) }, { alg: 'UNKNOWN', content: 'b'.repeat(64) }], properties: [{ name: 'threavise:internet-facing', value: 'true' }, { name: 'threavise:asset-criticality', value: 'Critical' }] },
      { type: 'library', name: 'express', version: '4.18.2', purl: 'pkg:npm/express@4.18.2' },
      { type: 'library', name: 'lodash', version: '4.17.21', purl: 'pkg:npm/lodash@4.17.21' }
    ]
  });
  assert.equal(parsed.format, 'CycloneDX');
  assert.equal(parsed.metadata.name, 'Payments API');
  assert.equal(parsed.sourceComponentCount, 3);
  assert.equal(parsed.uniqueComponentCount, 2);
  assert.equal(parsed.components[0].purl, 'pkg:npm/express@4.18.2');
  assert.equal(parsed.components[0].internetFacing, true);
  assert.equal(parsed.components[0].assetCriticality, 'Critical');
  assert.deepEqual(parsed.components[0].hashes, [{ algorithm: 'SHA-256', content: 'a'.repeat(64) }]);
  assert.equal(parsed.components[1].internetFacing, null);
  assert.match(parsed.fingerprint, /^[a-f0-9]{64}$/);
});

test('SPDX JSON parser extracts package URLs and CPE references', () => {
  const parsed = parseSbomDocument({
    spdxVersion: 'SPDX-2.3', name: 'Payments SBOM',
    packages: [{
      name: 'openssl', versionInfo: '3.0.0', SPDXID: 'SPDXRef-Package-openssl',
      checksums: [{ algorithm: 'SHA256', checksumValue: 'c'.repeat(64) }],
      externalRefs: [
        { referenceCategory: 'PACKAGE-MANAGER', referenceType: 'purl', referenceLocator: 'pkg:generic/openssl@3.0.0' },
        { referenceCategory: 'SECURITY', referenceType: 'cpe23Type', referenceLocator: 'cpe:2.3:a:openssl:openssl:3.0.0:*:*:*:*:*:*:*' }
      ]
    }]
  });
  assert.equal(parsed.format, 'SPDX');
  assert.equal(parsed.components[0].purl, 'pkg:generic/openssl@3.0.0');
  assert.ok(parsed.components[0].cpe.startsWith('cpe:2.3:'));
  assert.equal(parsed.components[0].internetFacing, null);
  assert.deepEqual(parsed.components[0].hashes, [{ algorithm: 'SHA-256', content: 'c'.repeat(64) }]);
});

test('SBOM parser rejects unsupported formats and empty component lists', () => {
  assert.throws(() => parseSbomDocument({ format: 'unknown' }), /Unsupported SBOM format/);
  assert.throws(() => parseSbomDocument({ bomFormat: 'CycloneDX', components: [] }), /does not contain importable named components/);
});

test('attack surface summary distinguishes known exposure from unknown exposure', () => {
  const result = summarizeAttackSurface([
    { internetFacing: true, assetCriticality: 'Critical' },
    { internetFacing: false, assetCriticality: 'High' },
    { internetFacing: null, assetCriticality: '' }
  ]);
  assert.deepEqual(result, { totalAssets: 3, internetFacingAssets: 1, criticalInternetFacingAssets: 1, exposureUnknown: 1, assetsWithCriticality: 2 });
});

test('MITRE ATT&CK coverage extracts technique identifiers without inventing mappings', () => {
  const result = extractAttackTechniques([
    { attackTechniques: ['T1190', 'T1059.001'] },
    { mitreAttack: [{ id: 't1190' }, { techniqueId: 'T1566' }] },
    { attackTechnique: 'no mapping supplied' }
  ]);
  assert.deepEqual(result, [{ id: 'T1190', count: 2 }, { id: 'T1059.001', count: 1 }, { id: 'T1566', count: 1 }]);
});
