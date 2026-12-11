'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { ensureInventoryMonitoringStart, isAdvisoryInMonitoringWindow } = require('../src/services/advisory-monitoring');

test('new component monitors advisories published on its monitoring start day', () => {
  const item = { component: 'Google Chrome', monitoringStartedAt: '2026-12-11T10:00:00+05:30' };
  assert.equal(isAdvisoryInMonitoringWindow({ publishedDate: '2026-12-11' }, item), true);
});

test('new component ignores older historical advisories', () => {
  const item = { component: 'Google Chrome', monitoringStartedAt: '2026-12-11T10:00:00+05:30' };
  assert.equal(isAdvisoryInMonitoringWindow({ publishedDate: '2026-12-10', firstSeenAt: '2026-12-10T23:00:00Z' }, item), false);
});

test('newly discovered advisory is eligible when it has no publication date', () => {
  const item = { monitoringStartedAt: '2026-12-11T10:00:00Z' };
  assert.equal(isAdvisoryInMonitoringWindow({ firstSeenAt: '2026-12-12T01:00:00Z' }, item), true);
});

test('material advisory update after monitoring starts is eligible for reassessment', () => {
  const item = { monitoringStartedAt: '2026-12-11T10:00:00Z' };
  assert.equal(isAdvisoryInMonitoringWindow({ publishedDate: '2026-12-01', lastModifiedDate: '2026-12-12' }, item), true);
});

test('legacy inventory receives a stable monitoring start timestamp', () => {
  const item = {};
  assert.equal(ensureInventoryMonitoringStart(item, '2026-12-11T00:00:00Z'), '2026-12-11T00:00:00Z');
  assert.equal(ensureInventoryMonitoringStart(item, '2026-12-12T00:00:00Z'), '2026-12-11T00:00:00Z');
});

test('advisory first discovered on the monitoring start day is eligible', () => {
  const item = { monitoringStartedAt: '2026-12-11T16:00:00+05:30' };
  assert.equal(isAdvisoryInMonitoringWindow({ firstSeenAt: '2026-12-11T09:00:00Z' }, item), true);
});

test('historical CVEs are not eligible solely because a feed refreshed them today', () => {
  const item = { monitoringStartedAt: '2026-12-11T00:00:00Z' };
  assert.equal(isAdvisoryInMonitoringWindow({ publishedDate: '2024-01-01', lastSeenAt: '2026-12-12T00:00:00Z' }, item), false);
});

test('late ingestion does not turn an old published CVE into a new finding', () => {
  const item = { monitoringStartedAt: '2026-12-11T00:00:00Z' };
  assert.equal(isAdvisoryInMonitoringWindow({
    publishedDate: '2024-01-01',
    firstSeenAt: '2026-12-12T00:00:00Z'
  }, item), false);
});

test('advisories without any publication or first-seen date remain eligible for review', () => {
  const item = { monitoringStartedAt: '2026-12-11T00:00:00Z' };
  assert.equal(isAdvisoryInMonitoringWindow({ cve: 'CVE-2026-9999' }, item), true);
});
