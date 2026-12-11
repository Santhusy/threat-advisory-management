'use strict';

const TERMINAL_STATUSES = new Set([
  'verified patched', 'not affected', 'accepted risk', 'false positive', 'n/a', 'closed'
]);
const ACTIONABLE_VERDICTS = new Set(['IMPACTED', 'LIKELY IMPACTED', 'VERIFY MATCH']);

function reportedAt(row) {
  for (const value of [row?.reportedDate, row?.publishedDate, row?.identifiedAt, row?.lastSeenAt]) {
    const time = Date.parse(value || '');
    if (Number.isFinite(time)) return time;
  }
  return 0;
}

function componentTrackKey(row) {
  const inventoryId = String(row?.inventoryItemId || row?.inventoryId || row?.inventoryComponentId || '').trim();
  const product = String(row?.productId || row?.productMasterId || row?.product || '').trim().toLowerCase();
  const component = String(row?.componentId || row?.matched || row?.component || '').trim().toLowerCase();
  const identity = inventoryId || [product, component].join('|');
  const deployment = String(row?.deployment || row?.scope || 'product').trim().toLowerCase();
  const environment = String(row?.environment || 'unspecified').trim().toLowerCase();
  return [identity, deployment, environment].join('|');
}

/**
 * Creates one active remediation assignment per inventory component/deployment track.
 * All CVE records remain in the result set; older unresolved records are background
 * findings and are never silently closed or marked patched by this prioritization.
 */
function prioritizeComponentRemediation(rows = [], options = {}) {
  const findings = Array.isArray(rows) ? rows : [];
  const isActionableVerdict = typeof options.isActionableVerdict === 'function'
    ? options.isActionableVerdict
    : verdict => ACTIONABLE_VERDICTS.has(String(verdict || '').trim().toUpperCase());
  const groups = new Map();

  for (const row of findings) {
    const key = componentTrackKey(row);
    const group = groups.get(key) || [];
    group.push(row);
    groups.set(key, group);
  }

  const result = new Map();
  for (const group of groups.values()) {
    const unresolved = group.filter(row =>
      isActionableVerdict(row?.verdict) &&
      !TERMINAL_STATUSES.has(String(row?.status || 'Open').trim().toLowerCase())
    ).sort((a, b) =>
      reportedAt(b) - reportedAt(a) ||
      String(b?.cve || b?.advisoryId || '').localeCompare(String(a?.cve || a?.advisoryId || ''))
    );
    const primary = unresolved[0] || null;
    const primaryId = primary ? String(primary.id || primary.cve || primary.advisoryId || '') : '';
    for (const row of group) {
      const id = String(row.id || row.cve || row.advisoryId || '');
      const isPrimary = !!primary && row === primary;
      result.set(row, {
        isPrimaryRemediationAssignment: isPrimary,
        remediationAssignmentPriority: isPrimary ? 'Primary Remediation' : unresolved.includes(row) ? 'Background Finding' : 'No Active Assignment',
        primaryRemediationFindingId: primaryId
      });
    }
  }

  return findings.map(row => ({
    ...row,
    ...(result.get(row) || {
      isPrimaryRemediationAssignment: false,
      remediationAssignmentPriority: 'No Active Assignment',
      primaryRemediationFindingId: ''
    })
  }));
}

module.exports = { prioritizeComponentRemediation, componentTrackKey, reportedAt };
