'use strict';

function dayKey(value) {
  const input = String(value || '').trim();
  if (!input) return '';
  const match = input.match(/^(\d{4}-\d{2}-\d{2})/);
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
  const publishedDay = dayKey(advisory && (advisory.publishedDate || advisory.publishedAt));
  const modifiedDay = dayKey(advisory && advisory.lastModifiedDate);
  // Publication/update dates take precedence over ingestion time. A historical
  // advisory first imported today must not become a "new" vulnerability.
  const activityDay = [publishedDay, modifiedDay].filter(Boolean).sort().pop() ||
    dayKey(advisory && advisory.firstSeenAt);
  // Some sources and imported/test records do not provide publication dates.
  // Do not silently drop those advisories; include them for review because their
  // age cannot be established reliably.
  return !activityDay || activityDay >= start;
}

module.exports = { dayKey, ensureInventoryMonitoringStart, isAdvisoryInMonitoringWindow };
