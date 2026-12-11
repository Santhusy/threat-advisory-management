'use strict';

function dayKey(value) {
  const input = String(value || '').trim();
  if (!input) return '';
  const match = input.match(/^(\\d{4}-\\d{2}-\\d{2})/);
  if (match) return match[1];
  const timestamp = Date.parse(input);
  return Number.isFinite(timestamp) ? new Date(timestamp).toISOString().slice(0, 10) : '';
}

function ensureInventoryMonitoringStart(item, now = new Date().toISOString()) {
  if (!item || typeof item !== 'object') return '';
  if (!String(item.monitoringStartedAt || '').trim()) item.monitoringStartedAt = now;
  return item.monitoringStartedAt;
}

function isAdvisoryInMonitoringWindow(advisory, inventoryItem) {
  const start = dayKey(inventoryItem && inventoryItem.monitoringStartedAt);
  // Legacy inventory is handled by the caller's one-time timestamp initialization.
  if (!start) return true;
  const advisoryDays = [
    advisory && advisory.publishedDate,
    advisory && advisory.publishedAt,
    advisory && advisory.lastModifiedDate,
    advisory && advisory.firstSeenAt
  ].map(dayKey).filter(Boolean);
  return advisoryDays.some(day => day >= start);
}

module.exports = { dayKey, ensureInventoryMonitoringStart, isAdvisoryInMonitoringWindow };
