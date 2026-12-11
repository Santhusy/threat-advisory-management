'use strict';

const ACTIONABLE_VERDICTS = new Set(['IMPACTED', 'LIKELY IMPACTED']);
const TERMINAL_STATUSES = new Set([
  'Verified Patched', 'Not Affected', 'Accepted risk', 'False positive', 'N/A', 'Closed'
]);

function isBaselineEligible(result) {
  return result && ACTIONABLE_VERDICTS.has(String(result.verdict || '').toUpperCase()) &&
    !TERMINAL_STATUSES.has(String(result.status || '').trim());
}

function getImpactBaselineStatus(db) {
  const results = Array.isArray(db.results) ? db.results : [];
  const unbaselinedCount = results.filter(result => isBaselineEligible(result) && !result.baselineAt).length;
  return {
    completedAt: db.impactBaseline?.completedAt || '',
    baselineAt: db.impactBaseline?.baselineAt || '',
    baselinedCount: Number(db.impactBaseline?.baselinedCount) || 0,
    unbaselinedCount
  };
}

function baselineExistingImpactFindings({ db, actor = 'System', now = new Date() }) {
  const timestamp = now instanceof Date ? now.toISOString() : new Date(now).toISOString();
  const results = Array.isArray(db.results) ? db.results : [];
  const newlyBaselined = [];
  for (const result of results) {
    if (!isBaselineEligible(result) || result.baselineAt) continue;
    result.baselineAt = timestamp;
    newlyBaselined.push(result);
  }

  const ids = new Set(newlyBaselined.map(result => String(result.id || '')));
  let blockedEmails = 0;
  for (const item of db.impactEmailOutbox || []) {
    if (item.type !== 'affected' || item.status !== 'Pending' || !ids.has(String(item.resultId || ''))) continue;
    item.status = 'Blocked';
    item.lastError = 'Blocked because this finding was included in the initial impact baseline.';
    item.updatedAt = timestamp;
    const result = results.find(row => String(row.id || '') === String(item.resultId || ''));
    if (result && result.impactEmailEventKey === item.eventKey) result.impactEmailEventKey = '';
    blockedEmails++;
  }

  db.impactBaseline = {
    baselineAt: db.impactBaseline?.baselineAt || timestamp,
    completedAt: timestamp,
    baselinedCount: (Number(db.impactBaseline?.baselinedCount) || 0) + newlyBaselined.length,
    lastActor: actor
  };

  if (newlyBaselined.length) {
    db.auditLog = Array.isArray(db.auditLog) ? db.auditLog : [];
    db.auditLog.unshift({
      id: 'impact-baseline-' + timestamp,
      event: 'Initial impact findings baselined',
      action: 'Initial impact findings baselined',
      changedBy: actor,
      changedAt: timestamp,
      status: 'Completed',
      comment: newlyBaselined.length + ' existing open impacted findings were baselined; ' + blockedEmails + ' pending notification email(s) were blocked.',
      source: 'Impact notification baseline',
      findingCount: newlyBaselined.length,
      blockedEmailCount: blockedEmails
    });
    db.auditLog = db.auditLog.slice(0, 5000);
  }

  return {
    baselinedCount: newlyBaselined.length,
    blockedEmails,
    ...getImpactBaselineStatus(db)
  };
}

module.exports = { isBaselineEligible, getImpactBaselineStatus, baselineExistingImpactFindings };
