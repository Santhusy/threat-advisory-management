'use strict';

function createRemediationAudit({ getDb, getTeams, getUsers, crypto }) {
  return function appendRemediationAudit(result, event, details = {}) {
    const db = getDb();
    const teams = getTeams();
    const users = getUsers();
    db.auditLog = Array.isArray(db.auditLog) ? db.auditLog : [];
    const team = (teams || []).find(item => item.id === (result.teamId || ''));
    const owner = (users || []).find(item => item.id === result.assignedTo);
    db.auditLog.unshift({
      id: crypto.randomUUID(),
      event,
      action: event,
      resultId: result.id,
      cve: result.cve || result.advisoryId || '',
      product: result.product || '',
      component: result.matched || result.component || '',
      environment: result.environment || '',
      teamId: result.teamId || '',
      teamName: team?.name || 'Unassigned',
      assignedTo: owner?.displayName || owner?.username || result.assignedTo || 'Unassigned',
      previousAssignee: details.previousAssignee,
      newAssignee: details.newAssignee,
      previousStatus: details.previousStatus,
      status: details.status ?? result.status ?? '',
      previousVersion: details.previousVersion,
      newVersion: details.newVersion,
      patchedVersion: details.patchedVersion ?? result.patchedVersion ?? '',
      changedBy: details.changedBy || 'System',
      changedById: details.changedById || '',
      changedAt: details.changedAt || new Date().toISOString(),
      comment: details.comment || '',
      reason: details.reason || '',
      source: details.source || 'Remediation workflow'
    });
    db.auditLog = db.auditLog.slice(0, 5000);
  };
}

module.exports = { createRemediationAudit };
