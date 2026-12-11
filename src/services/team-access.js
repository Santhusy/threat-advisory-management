/* team-scoped-data-access-v1 */
'use strict';

const { normalizeDashboardResults } = require('./dashboard-normalization');

function createTeamAccessService({ getDb, getTeams, getSettings, norm, cleanUser }) {
  function isCrossTeamUser(user) {
    return ['admin', 'superadmin'].includes(String(user?.role || '').toLowerCase());
  }

  function userTeamSet(user) {
    return new Set((user?.teamIds || []).map(value => String(value)));
  }

  function teamScopedResults(user) {
    const db = getDb();
    const normalized = normalizeDashboardResults({
      results: db.results || [],
      inventory: db.inventory || [],
      onPremInventory: db.onPremInventory || [],
      products: db.products || [],
      teams: getTeams() || []
    }).map(row => ['Patched', 'Validation Pending'].includes(row.status) ? { ...row, status: 'Patch Applied' } : row);
    if (isCrossTeamUser(user)) return normalized;
    const allowed = userTeamSet(user);
    return normalized.filter(row => allowed.has(String(row.teamId || '')));
  }

  function visibleResults(user) {
    const db = getDb();
    if (user.role === 'admin' || user.role === 'superadmin') return db.results;
    const teamIds = user.teamIds || [];
    return db.results.filter(row => row.assignedTo === user.id || (row.teamId && teamIds.includes(row.teamId)));
  }

  function assignedNotifications(user) {
    const db = getDb();
    const dismissals = Array.isArray(db.notificationDismissals) ? db.notificationDismissals : [];
    return visibleResults(user)
      .filter(row => row.assignedTo === user.id &&
        ['IMPACTED', 'LIKELY IMPACTED', 'VERIFY MATCH'].includes(row.verdict) &&
        !['Verified Patched', 'Not Affected', 'False positive', 'Accepted risk'].includes(row.status))
      .filter(row => {
        const fingerprint = [row.assignedAt || row.updatedAt || '', row.status || 'Open', row.verdict || ''].join('|');
        return !dismissals.some(item => String(item.userId) === String(user.id) &&
          String(item.resultId) === String(row.id) && String(item.fingerprint || '') === fingerprint);
      })
      .map(row => ({
        id: row.id,
        cve: row.cve || row.advisoryId,
        component: row.component,
        product: row.product,
        severity: row.severity,
        verdict: row.verdict,
        status: row.status || 'Open',
        assignedAt: row.assignedAt || row.updatedAt || ''
      }));
  }

  function teamScopedDashboardData(user) {
    const db = getDb();
    const teams = getTeams();
    const settings = getSettings();
    const elevated = isCrossTeamUser(user);
    const allowed = userTeamSet(user);
    const productById = new Map((db.products || []).map(product => [String(product.id || ''), product]));
    const productByName = new Map((db.products || []).map(product => [norm(product.name), product]));
    const inventoryTeamId = row => {
      const productId = String(row?.productId || row?.productMasterId || '');
      const product = (productId && productById.get(productId)) || productByName.get(norm(row?.product));
      return String(row?.teamId || product?.teamId || '');
    };
    const owns = row => !!row && allowed.has(inventoryTeamId(row));
    const inventory = elevated ? (db.inventory || []) : (db.inventory || []).filter(owns);
    const onPremInventory = elevated ? (db.onPremInventory || []) : (db.onPremInventory || []).filter(owns);
    const results = teamScopedResults(user);
    const resultIds = new Set(results.map(row => String(row.id)));
    const productIds = new Set(inventory.concat(onPremInventory)
      .flatMap(row => [row.productId, row.productMasterId].filter(Boolean).map(String)));
    const productNames = new Set(inventory.concat(onPremInventory).map(row => norm(row.product)).filter(Boolean));
    const products = elevated ? (db.products || []) : (db.products || [])
      .filter(row => owns(row) || productIds.has(String(row.id || '')) || productNames.has(norm(row.name)));
    const cves = new Set(results.map(row => String(row.cve || row.advisoryId || '').trim().toUpperCase()).filter(Boolean));
    const components = new Set(inventory.concat(onPremInventory).map(row => norm(row.component)).filter(Boolean));
    const advisories = elevated ? (db.advisories || []) : (db.advisories || []).filter(row => {
      const cve = String(row.cve || row.advisoryId || row.id || '').trim().toUpperCase();
      return (cve && cves.has(cve)) || components.has(norm(row.component));
    });
    const auditLog = elevated ? (db.auditLog || []) :
      (db.auditLog || []).filter(event => owns(event) || resultIds.has(String(event.resultId || '')));
    const notificationQueue = elevated ? (db.notificationQueue || []) :
      (db.notificationQueue || []).filter(item => owns(item) || resultIds.has(String(item.resultId || '')));
    const visibleTeams = elevated ? teams : (teams || []).filter(team => allowed.has(String(team.id || '')));
    // assignedNotifications already applies visibleResults team/user scoping.
    const notifications = assignedNotifications(user) || [];
    const remediationSummary = {
      total: results.length,
      patched: results.filter(row => row.status === 'Verified Patched').length,
      patchApplied: results.filter(row => row.status === 'Patch Applied').length,
      open: results.filter(row => ['Open', 'Acknowledged', 'In Progress'].includes(row.status || 'Open')).length
    };

    const feedLog = elevated
      ? (db.feedLog || []).slice(0, 12).map(item => ({
          source: item.source || '',
          time: item.time || '',
          added: Number(item.added) || 0,
          updated: Number(item.updated) || 0
        }))
      : [];

    // Return only fields consumed by the browser workspace. In particular,
    // never spread internal report snapshots or the email-delivery outbox into
    // the general dashboard response.
    return {
      updatedAt: db.updatedAt || null,
      advisories,
      inventory,
      onPremInventory,
      results,
      products,
      teams: visibleTeams,
      auditLog,
      feedLog,
      currentUser: cleanUser(user),
      notifications,
      notificationQueueCount: elevated
        ? (db.notificationQueue || []).filter(row => row.status === 'Pending review').length
        : notificationQueue.filter(row => row.status === 'Pending review').length,
      remediationSummary,
      priorityRules: settings.priorityRules || {}
    };
  }

  return {
    isCrossTeamUser,
    userTeamSet,
    teamScopedResults,
    teamScopedDashboardData,
    visibleResults,
    assignedNotifications
  };
}

module.exports = { createTeamAccessService };
