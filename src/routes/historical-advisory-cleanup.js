'use strict';

function dateOnly(value) {
  const text = String(value || '').trim();
  if (!text) return '';
  const parsed = new Date(text);
  if (Number.isNaN(parsed.getTime())) return '';
  return parsed.toISOString().slice(0, 10);
}

function advisoryDate(item) {
  return dateOnly(item?.publishedDate || item?.firstSeenAt || item?.discoveredAt || item?.createdAt);
}

function validateRange(from, to) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(from) || !/^\d{4}-\d{2}-\d{2}$/.test(to)) return 'Select a valid start and end date.';
  if (from > to) return 'The start date must be on or before the end date.';
  return '';
}

function buildCleanupPreview(db, from, to) {
  const advisories = Array.isArray(db.advisories) ? db.advisories : [];
  const results = Array.isArray(db.results) ? db.results : [];
  const linkedIds = new Set();
  const linkedCves = new Set();
  for (const result of results) {
    if (result?.advisoryId) linkedIds.add(String(result.advisoryId));
    if (result?.id) linkedIds.add(String(result.id));
    if (result?.cve) linkedCves.add(String(result.cve).toUpperCase());
  }
  let eligible = 0, protectedCount = 0, missingDate = 0;
  for (const item of advisories) {
    const published = advisoryDate(item);
    if (!published) { missingDate++; continue; }
    if (published < from || published > to) continue;
    const ids = [item.id, item.advisoryId].filter(Boolean).map(String);
    const cve = String(item.cve || '').toUpperCase();
    const linked = ids.some(id => linkedIds.has(id)) || (!!cve && linkedCves.has(cve));
    if (linked) protectedCount++; else eligible++;
  }
  return { totalInRange: eligible + protectedCount, eligible, protected: protectedCount, missingDate, from, to };
}


function advisoryFirstSeenTimestamp(item) { return Date.parse(item?.firstSeenAt || item?.discoveredAt || item?.createdAt || ''); }

function buildRetentionPreview(db, retentionDays, now = new Date()) {
  const cutoff = now.getTime() - Math.max(1, Number(retentionDays) || 10) * 86400000;
  const advisories = Array.isArray(db.advisories) ? db.advisories : [];
  const results = Array.isArray(db.results) ? db.results : [];
  const linkedIds = new Set(), linkedCves = new Set();
  for (const result of results) {
    if (result?.advisoryId) linkedIds.add(String(result.advisoryId));
    if (result?.id) linkedIds.add(String(result.id));
    if (result?.cve) linkedCves.add(String(result.cve).toUpperCase());
  }
  let eligible = 0, protectedCount = 0, missingFirstSeenAt = 0;
  for (const item of advisories) {
    const firstSeen = advisoryFirstSeenTimestamp(item);
    if (!Number.isFinite(firstSeen)) { missingFirstSeenAt++; continue; }
    if (firstSeen > cutoff) continue;
    const ids = [item.id, item.advisoryId].filter(Boolean).map(String);
    const cve = String(item.cve || '').toUpperCase();
    if (ids.some(id => linkedIds.has(id)) || (!!cve && linkedCves.has(cve))) protectedCount++;
    else eligible++;
  }
  return { eligible, protected: protectedCount, missingFirstSeenAt, cutoff: new Date(cutoff).toISOString(), retentionDays: Math.max(1, Number(retentionDays) || 10) };
}

function runAutomaticAdvisoryCleanup({ db, settings, saveDb, crypto, now = new Date() }) {
  const config = settings?.advisoryRetention || {};
  if (config.enabled !== true) return { skipped: true, reason: 'disabled' };
  const days = Math.max(1, Math.min(365, Number(config.retentionDays) || 10));
  const preview = buildRetentionPreview(db, days, now);
  const cutoff = Date.parse(preview.cutoff);
  const results = Array.isArray(db.results) ? db.results : [];
  const linkedIds = new Set(), linkedCves = new Set();
  for (const result of results) {
    if (result?.advisoryId) linkedIds.add(String(result.advisoryId));
    if (result?.id) linkedIds.add(String(result.id));
    if (result?.cve) linkedCves.add(String(result.cve).toUpperCase());
  }
  const before = Array.isArray(db.advisories) ? db.advisories : [];
  const kept = [];
  let deleted = 0;
  for (const item of before) {
    const firstSeen = Date.parse(item?.firstSeenAt || '');
    if (!Number.isFinite(firstSeen) || firstSeen > cutoff) { kept.push(item); continue; }
    const ids = [item.id, item.advisoryId].filter(Boolean).map(String);
    const cve = String(item.cve || '').toUpperCase();
    const linked = ids.some(id => linkedIds.has(id)) || (!!cve && linkedCves.has(cve));
    if (linked) kept.push(item); else deleted++;
  }
  db.advisories = kept;
  db.auditLog = Array.isArray(db.auditLog) ? db.auditLog : [];
  db.auditLog.unshift({
    id: crypto.randomUUID(), event: 'Automatic advisory retention cleanup',
    action: 'Expired unlinked advisory records deleted', changedBy: 'System (Automatic Retention)',
    changedById: '', changedAt: now.toISOString(), source: 'Automatic Advisory Retention',
    retentionDays: days, cutoffAt: preview.cutoff, deletedCount: deleted,
    protectedCount: preview.protected, missingFirstSeenAt: preview.missingFirstSeenAt,
    comment: 'Deleted only expired unlinked advisory feed records. Linked findings and all inventory, remediation, users, teams and audit history were preserved.'
  });
  db.auditLog = db.auditLog.slice(0, 5000);
  saveDb();
  return { deleted, protected: preview.protected, missingFirstSeenAt: preview.missingFirstSeenAt, retentionDays: days, cutoff: preview.cutoff };
}

async function handleHistoricalAdvisoryCleanupRoute({ req, res, u, a, body, send, requireRole, db, saveDb, crypto, settings, saveSettings }) {
  if (!['/api/admin/advisory-cleanup/preview', '/api/admin/advisory-cleanup/delete', '/api/admin/advisory-cleanup/retention-settings', '/api/admin/advisory-cleanup/retention-preview'].includes(u.pathname)) return false;
  if (!requireRole(a, res, ['superadmin'])) return true;

  if (u.pathname.endsWith('/retention-settings')) {
    if (req.method === 'GET') {
      const config = settings?.advisoryRetention || { enabled: false, retentionDays: 10, nextRunAt: null, lastRunAt: null, lastRunSummary: null };
      send(res, 200, { config });
      return true;
    }
    if (req.method !== 'POST') { send(res, 405, { error: 'Use GET or POST for this operation.' }); return true; }
    const submitted = await body(req);
    const days = Number(submitted.retentionDays);
    if (![10, 15, 30, 60, 90, 180, 365].includes(days)) {
      send(res, 400, { error: 'Choose a supported retention period.' });
      return true;
    }
    settings.advisoryRetention = {
      ...(settings.advisoryRetention || {}),
      enabled: submitted.enabled === true,
      retentionDays: days,
      nextRunAt: submitted.enabled === true ? new Date(Date.now() + 60000).toISOString() : null,
      updatedAt: new Date().toISOString()
    };
    saveSettings();
    send(res, 200, { ok: true, config: settings.advisoryRetention });
    return true;
  }

  if (u.pathname.endsWith('/retention-preview')) {
    if (req.method !== 'POST') { send(res, 405, { error: 'Use POST for this operation.' }); return true; }
    const submitted = await body(req);
    const days = Number(submitted.retentionDays);
    if (![10, 15, 30, 60, 90, 180, 365].includes(days)) { send(res, 400, { error: 'Choose a supported retention period.' }); return true; }
    send(res, 200, { preview: buildRetentionPreview(db, days) });
    return true;
  }

  const payload = req.method === 'GET'
    ? Object.fromEntries(u.searchParams.entries())
    : req.method === 'POST' ? await body(req) : null;
  if (!payload) { send(res, 405, { error: 'Use GET or POST for this operation.' }); return true; }

  const from = String(payload.dateFrom || '').trim();
  const to = String(payload.dateTo || '').trim();
  const invalid = validateRange(from, to);
  if (invalid) { send(res, 400, { error: invalid }); return true; }

  const preview = buildCleanupPreview(db, from, to);
  if (u.pathname.endsWith('/preview')) {
    send(res, 200, { preview });
    return true;
  }

  if (req.method !== 'POST' || String(payload.confirmation || '') !== 'DELETE') {
    send(res, 400, { error: 'Type DELETE to confirm this operation.' });
    return true;
  }

  const results = Array.isArray(db.results) ? db.results : [];
  const linkedIds = new Set();
  const linkedCves = new Set();
  for (const result of results) {
    if (result?.advisoryId) linkedIds.add(String(result.advisoryId));
    if (result?.id) linkedIds.add(String(result.id));
    if (result?.cve) linkedCves.add(String(result.cve).toUpperCase());
  }
  const before = Array.isArray(db.advisories) ? db.advisories : [];
  const kept = [];
  let deleted = 0;
  for (const item of before) {
    const published = advisoryDate(item);
    if (!published || published < from || published > to) { kept.push(item); continue; }
    const ids = [item.id, item.advisoryId].filter(Boolean).map(String);
    const cve = String(item.cve || '').toUpperCase();
    const linked = ids.some(id => linkedIds.has(id)) || (!!cve && linkedCves.has(cve));
    if (linked) kept.push(item); else deleted++;
  }
  db.advisories = kept;
  db.auditLog = Array.isArray(db.auditLog) ? db.auditLog : [];
  db.auditLog.unshift({
    id: crypto.randomUUID(),
    event: 'Historical advisory cleanup',
    action: 'Advisory records deleted',
    changedBy: a.user?.username || a.user?.id || 'Super Admin',
    changedById: a.user?.id || '',
    changedAt: new Date().toISOString(),
    source: 'Super Admin Administration Console',
    dateFrom: from,
    dateTo: to,
    deletedCount: deleted,
    protectedCount: preview.protected,
    comment: 'Deleted only unlinked advisory feed records. Findings, remediation history, inventory, users, teams and audit history were preserved.'
  });
  db.auditLog = db.auditLog.slice(0, 5000);
  saveDb();
  send(res, 200, { ok: true, deleted, protected: preview.protected, remainingAdvisories: kept.length, dateFrom: from, dateTo: to });
  return true;
}

module.exports = { handleHistoricalAdvisoryCleanupRoute, buildCleanupPreview, buildRetentionPreview, runAutomaticAdvisoryCleanup };
