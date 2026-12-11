'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { discoveryReviewMetadata } = require('../src/services/component-discovery-review');

test('new CVEs enter a visible review state with their discovery batch', () => {
  const metadata = discoveryReviewMetadata(null, 'DB-CHROME-001', '2026-12-11T10:00:00.000Z');
  assert.deepEqual(metadata, {
    discoveryBatchId: 'DB-CHROME-001',
    discoveryBatchAt: '2026-12-11T10:00:00.000Z',
    discoveryReviewStatus: 'New',
    discoveryReviewedAt: ''
  });
});

test('existing CVE review state is preserved across later scans', () => {
  const previous = {
    discoveryBatchId: 'DB-CHROME-001',
    discoveryBatchAt: '2026-12-10T10:00:00.000Z',
    discoveryReviewStatus: 'Reviewed',
    discoveryReviewedAt: '2026-12-10T11:00:00.000Z'
  };
  assert.deepEqual(discoveryReviewMetadata(previous, 'DB-CHROME-002', '2026-12-11T10:00:00.000Z'), previous);
});

test('legacy existing CVEs are not incorrectly marked as newly discovered', () => {
  assert.equal(discoveryReviewMetadata({ id: 'legacy-cve' }, 'DB-NEW').discoveryReviewStatus, 'Reviewed');
});
