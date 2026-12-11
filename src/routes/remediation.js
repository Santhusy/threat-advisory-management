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

async function handleRemediationNotificationRoutes(deps) {
  const {
    req, res, u, a, send, requireRole, body, assignedNotifications,
    getImpactNotificationSettings, smtpIsConfigured, getDb, getUsers, getTeams,
    saveDb, processImpactEmailOutbox, queueImpactEmailForUser,
    baselineImpactFindings, getImpactBaselineStatus, crypto
  } = deps;

  if (req.method === 'GET' && u.pathname === '/api/notifications') {
    send(res, 200, { notifications: assignedNotifications(a.user) });
    return true;
  }

  if (req.method === 'POST' && u.pathname === '/api/notifications/clear') {
    const db = getDb();
    const current = assignedNotifications(a.user) || [];
    const userId = String(a.user?.id || '');
    if (!userId) {
      send(res, 401, { error: 'A signed-in user is required to clear notifications.' });
      return true;
    }
    db.notificationDismissals = Array.isArray(db.notificationDismissals) ? db.notificationDismissals : [];
    const existing = new Set(db.notificationDismissals
      .filter(item => String(item.userId) === userId)
      .map(item => String(item.resultId) + '|' + String(item.fingerprint || '')));
    let cleared = 0;
    for (const item of current) {
      const fingerprint = [item.assignedAt || '', item.status || 'Open', item.verdict || ''].join('|');
      const key = String(item.id) + '|' + fingerprint;
      if (existing.has(key)) continue;
      db.notificationDismissals.push({ userId, resultId: String(item.id), fingerprint, dismissedAt: new Date().toISOString() });
      existing.add(key);
      cleared++;
    }
    saveDb();
    send(res, 200, { ok: true, cleared, notifications: assignedNotifications(a.user) });
    return true;
  }

  if (req.method === 'GET' && u.pathname === '/api/admin/impact-baseline') {
    if (!requireRole(a, res, ['admin'])) return true;
    send(res, 200, { baseline: getImpactBaselineStatus() });
    return true;
  }

  if (req.method === 'POST' && u.pathname === '/api/admin/impact-baseline') {
    if (!requireRole(a, res, ['admin'])) return true;
    const result = baselineImpactFindings(a.user?.displayName || a.user?.username || a.user?.id || 'Admin');
    saveDb();
    send(res, 200, { ok: true, baseline: result });
    return true;
  }

  if (req.method === 'GET' && u.pathname === '/api/admin/impact-email-settings') {
    if (!requireRole(a, res, ['admin'])) return true;
    send(res, 200, {
      settings: getImpactNotificationSettings(),
      smtpConfigured: typeof smtpIsConfigured === 'function' && smtpIsConfigured()
    });
    return true;
  }

  if (req.method === 'POST' && u.pathname === '/api/admin/impact-email-settings') {
    if (!requireRole(a, res, ['admin'])) return true;
    const b = await body(req);
    const cfg = getImpactNotificationSettings();
    if (typeof b.enabled !== 'boolean') {
      send(res, 400, { error: 'Specify whether email notifications should be enabled.' });
      return true;
    }
    const wasEnabled = cfg.enabled;
    const db = getDb();
    if (b.enabled && !wasEnabled && !db.impactBaseline?.completedAt) {
      baselineImpactFindings(a.user?.displayName || a.user?.username || a.user?.id || 'Admin');
    }
    cfg.enabled = b.enabled;
    if (wasEnabled && !cfg.enabled) {
      const db = getDb();
      for (const item of db.impactEmailOutbox || []) {
        if (item.status !== 'Pending') continue;
        item.status = 'Blocked';
        item.lastError = 'Blocked because the Admin disabled email notifications.';
        item.updatedAt = new Date().toISOString();
        if (item.type === 'affected') {
          const result = (db.results || []).find(x => x.id === item.resultId);
          if (result && result.impactEmailEventKey === item.eventKey) result.impactEmailEventKey = '';
        }
      }
    }
    db.impactNotificationSettings = cfg;
    saveDb();
    processImpactEmailOutbox().catch(() => {});
    send(res, 200, {
      ok: true,
      settings: cfg,
      smtpConfigured: typeof smtpIsConfigured === 'function' && smtpIsConfigured()
    });
    return true;
  }

  if (req.method === 'POST' && u.pathname === '/api/admin/impact-reminder') {
    if (!requireRole(a, res, ['admin'])) return true;
    const b = await body(req);
    const cfg = getImpactNotificationSettings();
    const message = String(b.message || '').trim().slice(0, 2000);
    if (!cfg.enabled) {
      send(res, 409, { error: 'Email notifications are disabled. Enable them under Notifications & Reminders before sending a manual reminder.' });
      return true;
    }
    if (!message) {
      send(res, 400, { error: 'Enter a reminder message.' });
      return true;
    }
    if (b.userId && b.teamId) {
      send(res, 400, { error: 'Select either one user or one team, not both.' });
      return true;
    }
    if (!b.userId && !b.teamId) {
      send(res, 400, { error: 'Select a user or a team to receive the reminder.' });
      return true;
    }
    const users = getUsers();
    const teams = getTeams();
    let targets = [];
    if (b.userId) {
      const target = users.find(x => x.id === b.userId && x.active !== false);
      if (target) targets = [target];
    } else {
      if (!teams.some(x => x.id === b.teamId)) {
        send(res, 400, { error: 'Select a valid team.' });
        return true;
      }
      targets = users.filter(x => x.active !== false && (x.teamIds || []).includes(b.teamId));
    }
    targets = targets.filter(x => String(x.email || '').trim());
    if (!targets.length) {
      send(res, 400, { error: 'No active users with email addresses were found for the selected recipient.' });
      return true;
    }
    const subject = String(b.subject || 'Reminder from Threavise').trim().slice(0, 160);
    let queued = 0;
    for (const target of targets) {
      if (queueImpactEmailForUser(target, 'reminder', subject, message, 'reminder:' + crypto.randomUUID() + ':' + target.id)) queued++;
    }
    saveDb();
    processImpactEmailOutbox().catch(() => {});
    send(res, 200, { ok: true, queued, recipients: targets.length });
    return true;
  }

  return false;
}

module.exports = { createRemediationAudit, handleRemediationNotificationRoutes };
