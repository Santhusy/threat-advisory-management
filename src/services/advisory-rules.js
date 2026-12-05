'use strict';

function createAdvisoryRules({ getDb, getSettings, getTeams, getUsers, norm, crypto }) {
  function exploitationSignal(row) {
    if (row.kev === true || String(row.kev || '').toLowerCase() === 'yes') return 'Exploited (CISA KEV)';
    const epss = Number(row.epss);
    const threshold = Number(getSettings().priorityRules?.epssThreshold ?? 0.1);
    if (row.epss !== undefined && row.epss !== '' && Number.isFinite(epss)) {
      return epss >= threshold ? 'Not exploited, EPSS ≥ threshold' : 'Not exploited, EPSS < threshold';
    }
    return 'Exploitation data unavailable';
  }

  function priorityFor(row) {
    const rules = getSettings().priorityRules || {};
    const raw = Number(row.cvss);
    const hasCvss = row.cvss !== undefined && row.cvss !== '' && Number.isFinite(raw);
    const cvss = hasCvss ? raw : null;
    const epss = Number(row.epss);
    const hasEpss = row.epss !== undefined && row.epss !== '' && Number.isFinite(epss);
    const threshold = Number(rules.epssThreshold ?? 0.1);

    if (row.kev === true || String(row.kev || '').toLowerCase() === 'yes') return 'Critical';
    if (hasCvss && cvss >= Number(rules.critical?.cvss ?? 9)) return 'Critical';
    if (hasCvss && cvss >= Number(rules.high?.cvss ?? 7)) return hasEpss && epss >= threshold ? 'Critical' : 'High';
    if (hasCvss && cvss >= Number(rules.medium?.cvss ?? 4)) return hasEpss && epss >= threshold ? 'High' : 'Medium';
    if (hasCvss && cvss >= Number(rules.low?.cvss ?? 0.1)) return hasEpss && epss >= threshold ? 'Medium' : 'Low';
    if (!hasCvss && hasEpss && epss >= threshold) return 'High';
    return hasCvss ? 'Low' : 'Unrated';
  }

  function resultTrackingKey(cve, inventory) {
    const db = getDb();
    const cv = String(cve || '').trim().toUpperCase();
    const master = (db.products || []).find(product => norm(product.name) === norm(inventory.product));
    const product = String(inventory.productId || inventory.productMasterId || master?.id || norm(inventory.product));
    const component = String(inventory.componentId || norm(inventory.component));
    const environment = norm(inventory.environment || 'unspecified');
    const scope = norm(inventory.scope || 'product');
    return [cv, product, component, environment, scope].join('|');
  }

  function legacyResultTrackingKey(result) {
    return [
      String(result.cve || result.advisoryId || '').trim().toUpperCase(),
      norm(result.product),
      norm(result.matched || result.component),
      norm(result.environment || 'unspecified'),
      norm(result.scope || 'product')
    ].join('|');
  }

  function dedupeAdvisoryRecords() {
    const db = getDb();
    const records = new Map();
    for (const row of db.advisories || []) {
      const cve = String(row.cve || '').trim().toUpperCase();
      const identity = cve || String(row.advisoryId || row.id || '').trim().toUpperCase();
      const key = [identity, norm(row.component)].join('|');
      if (!identity) {
        records.set('unkeyed:' + crypto.randomUUID(), row);
        continue;
      }
      const old = records.get(key);
      if (!old) {
        records.set(key, row);
        continue;
      }
      for (const field of [
        'advisoryId', 'severity', 'cvss', 'epss', 'epssPercentile', 'epssDate', 'kev',
        'description', 'publishedDate', 'lastModifiedDate', 'source', 'affected', 'fixed',
        'url', 'priority', 'lastEnrichedAt', 'lastSeenAt'
      ]) {
        if (row[field] !== undefined && row[field] !== null && row[field] !== '') old[field] = row[field];
      }
      old.references = [...new Map(
        [...(old.references || []), ...(row.references || [])]
          .filter(item => item && item.url)
          .map(item => [item.url, item])
      ).values()];
      old.discoverySources = [...new Set([...(old.discoverySources || []), ...(row.discoverySources || []), row.source].filter(Boolean))];
      old.newsSources = [...new Set([...(old.newsSources || []), ...(row.newsSources || [])])];
    }
    const values = [...records.values()];
    const hasComponents = new Set(values.filter(row => row.cve && norm(row.component)).map(row => String(row.cve).toUpperCase()));
    db.advisories = values.filter(row => !(row.cve && !norm(row.component) && hasComponents.has(String(row.cve).toUpperCase())));
  }

  function isActionableVerdict(verdict) {
    return ['IMPACTED', 'LIKELY IMPACTED', 'VERIFY MATCH'].includes(verdict);
  }

  function logAutomaticRemediationChange(result, previousStatus, status, reason) {
    const db = getDb();
    const teams = getTeams();
    const users = getUsers();
    const now = new Date().toISOString();
    db.auditLog = db.auditLog || [];
    db.auditLog.unshift({
      id: crypto.randomUUID(),
      resultId: result.id,
      cve: result.cve || result.advisoryId || '',
      component: result.component || '',
      product: result.product || '',
      teamId: result.teamId || '',
      teamName: (teams.find(team => team.id === result.teamId) || {}).name || 'Unassigned',
      assignedTo: (users.find(user => user.id === result.assignedTo) || {}).displayName || '',
      status,
      previousStatus,
      comment: result.notes || '',
      reason,
      changedBy: 'System - automated CVE verification',
      changedAt: now,
      event: status === 'Verified Patched' ? 'Patch verified' :
        status === 'Open' && previousStatus === 'Verified Patched' ? 'Finding reopened' : 'Status updated',
      action: status === 'Verified Patched' ? 'Patch verified' :
        status === 'Open' && previousStatus === 'Verified Patched' ? 'Finding reopened' : 'Status updated',
      source: 'Automatic inventory rescan'
    });
    db.auditLog = db.auditLog.slice(0, 5000);
    result.updatedAt = now;
  }

  return {
    exploitationSignal,
    priorityFor,
    resultTrackingKey,
    legacyResultTrackingKey,
    dedupeAdvisoryRecords,
    isActionableVerdict,
    logAutomaticRemediationChange
  };
}

module.exports = { createAdvisoryRules };
