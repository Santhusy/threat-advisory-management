'use strict';

const TERMINAL_STATUSES = new Set([
  'verified patched', 'not affected', 'accepted risk', 'false positive', 'n/a', 'closed'
]);
const PENDING_STATUSES = new Set([
  'open', 'acknowledged', 'in progress', 'patch applied', 'validation pending'
]);
const ACTIONABLE_VERDICTS = new Set(['IMPACTED', 'LIKELY IMPACTED', 'VERIFY MATCH']);

function summarizeComponentRemediation(rows = []) {
  const findings = Array.isArray(rows) ? rows : [];
  const statusCounts = {};
  let actionRequiredCount = 0;
  let actionableCount = 0;
  const activeActionableVerdicts = new Set();

  for (const row of findings) {
    const status = String(row?.status || 'Open').trim() || 'Open';
    const statusKey = status.toLowerCase();
    statusCounts[status] = (statusCounts[status] || 0) + 1;
    const actionable = ACTIONABLE_VERDICTS.has(String(row?.verdict || '').trim().toUpperCase());
    if (actionable) actionableCount += 1;
    if (PENDING_STATUSES.has(statusKey) || (actionable && !TERMINAL_STATUSES.has(statusKey))) {
      actionRequiredCount += 1;
      if (actionable) activeActionableVerdicts.add(String(row?.verdict || '').trim().toUpperCase());
    }
  }

  const distinctStatuses = Object.keys(statusCounts);
  let status = 'Unknown';
  if (actionRequiredCount > 0) status = 'Action Required';
  else if (distinctStatuses.length === 1) status = distinctStatuses[0];
  else if (distinctStatuses.length > 1) status = 'Mixed';

  const statusOrder = [
    'Open', 'Acknowledged', 'In Progress', 'Patch Applied', 'Validation Pending',
    'Verified Patched', 'Not Affected', 'Accepted risk', 'False positive', 'N/A'
  ];
  const summaryText = statusOrder
    .filter(label => statusCounts[label])
    .map(label => statusCounts[label] + ' ' + label)
    .concat(distinctStatuses.filter(label => !statusOrder.includes(label)).map(label => statusCounts[label] + ' ' + label))
    .join(' · ');

  const verdictOrder = ['IMPACTED', 'LIKELY IMPACTED', 'VERIFY MATCH'];
  const verdict = verdictOrder.find(value => activeActionableVerdicts.has(value)) || verdictOrder.find(value =>
    findings.some(row => String(row?.verdict || '').trim().toUpperCase() === value)
  ) || String(findings[0]?.verdict || 'Unknown');

  return {
    status,
    statusCounts,
    summaryText,
    cveCount: findings.length,
    actionRequiredCount,
    actionableCount,
    verdict
  };
}

module.exports = { summarizeComponentRemediation };
