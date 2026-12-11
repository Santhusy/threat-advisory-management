'use strict';

const crypto = require('node:crypto');
const TERMINAL_STATUSES = new Set([
  'verified patched', 'not affected', 'accepted risk', 'false positive', 'n/a', 'closed'
]);
const ACTIONABLE_VERDICTS = new Set(['IMPACTED', 'LIKELY IMPACTED', 'VERIFY MATCH']);

function isOpenActionable(row, isActionableVerdict = verdict => ACTIONABLE_VERDICTS.has(String(verdict || '').trim().toUpperCase())) {
  return isActionableVerdict(row?.verdict) &&
    !TERMINAL_STATUSES.has(String(row?.status || 'Open').trim().toLowerCase());
}

function remediationCycleId(trackKey, firstFinding) {
  const identity = String(firstFinding?.id || firstFinding?.trackingKey || firstFinding?.cve || firstFinding?.advisoryId || 'unknown');
  const digest = crypto.createHash('sha256').update(String(trackKey) + '|' + identity).digest('hex').slice(0, 16);
  return 'RC-' + digest.toUpperCase();
}

/**
 * Assigns all currently open, applicable CVEs for a component/deployment track
 * to one remediation cycle. Closed-cycle records retain their original cycle ID.
 * When no cycle is active, the next newly discovered unresolved finding starts
 * a new cycle. This is metadata only; it never changes a CVE remediation status.
 */
function assignComponentRemediationCycles(rows = [], options = {}) {
  const findings = Array.isArray(rows) ? rows : [];
  const isActionableVerdict = options.isActionableVerdict;
  const trackKeyFor = typeof options.trackKeyFor === 'function'
    ? options.trackKeyFor
    : row => String(row?.inventoryItemId || row?.inventoryId || row?.inventoryComponentId || row?.component || row?.matched || 'unknown') +
      '|' + String(row?.deployment || row?.scope || 'product').toLowerCase() +
      '|' + String(row?.environment || 'unspecified').toLowerCase();
  const groups = new Map();
  for (const row of findings) {
    const key = trackKeyFor(row);
    const group = groups.get(key) || [];
    group.push(row);
    groups.set(key, group);
  }

  for (const [trackKey, group] of groups) {
    const active = group.filter(row => isOpenActionable(row, isActionableVerdict));
    if (!active.length) {
      for (const row of group) {
        if (row.remediationCycleId) row.remediationCycleStatus = 'Closed';
      }
      continue;
    }

    const existingCycleIds = [...new Set(active.map(row => String(row.remediationCycleId || '')).filter(Boolean))];
    const cycleId = existingCycleIds[0] || remediationCycleId(
      trackKey,
      [...active].sort((a, b) =>
        String(a.reportedDate || a.publishedDate || a.identifiedAt || '').localeCompare(
          String(b.reportedDate || b.publishedDate || b.identifiedAt || '')
        ) || String(a.id || a.cve || '').localeCompare(String(b.id || b.cve || ''))
      )[0]
    );

    for (const row of active) {
      // Preserve an existing active cycle ID; newly discovered findings join it.
      if (!row.remediationCycleId || !existingCycleIds.includes(String(row.remediationCycleId))) {
        row.remediationCycleId = cycleId;
      }
      row.remediationCycleStatus = 'Active';
    }
    for (const row of group) {
      if (row.remediationCycleId && !isOpenActionable(row, isActionableVerdict)) {
        row.remediationCycleStatus = 'Closed';
      }
    }
  }
  return findings;
}

module.exports = { assignComponentRemediationCycles, isOpenActionable, remediationCycleId };
