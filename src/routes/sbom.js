'use strict';

const { summarizeAttackSurface, extractAttackTechniques } = require('../services/sbom');

async function handleSbomRoutes(context = {}) {
  const { req, res, u, a, body, send, requireRole, db, teams, userTeamSet, isCrossTeamUser, crypto, persistInventoryAndQueueImpact, saveDb, teamScopedResults } = context;
  if (!u?.pathname?.startsWith('/api/sbom') && !u?.pathname?.startsWith('/api/attack-surface') && !u?.pathname?.startsWith('/api/mitre')) return false;
  if (!requireRole(a, res, ['admin', 'analyst'])) return true;
  const user = a.user;
  const elevated = isCrossTeamUser(user);
  const allowedTeams = userTeamSet(user);

  if (u.pathname.startsWith('/api/sbom')) {
    send(res, 410, { error: 'SBOM import is no longer supported. Manage components directly in Product Inventory.' });
    return true;
  }

  if (req.method === 'GET' && u.pathname === '/api/attack-surface/summary') {
    const inventory = [...(db.inventory || []), ...(db.onPremInventory || [])]
      .filter(item => elevated || allowedTeams.has(String(item.teamId || '')));
    send(res, 200, summarizeAttackSurface(inventory));
    return true;
  }

  if (req.method === 'GET' && u.pathname === '/api/mitre/coverage') {
    const findings = typeof teamScopedResults === 'function' ? (teamScopedResults(user) || []) : [];
    const advisories = Array.isArray(db.advisories) ? db.advisories : [];
    const techniques = extractAttackTechniques([...advisories, ...findings]);
    send(res, 200, { techniques, mappedRecords: techniques.reduce((sum, item) => sum + item.count, 0), unmappedFindings: findings.filter(row => !row.attackTechniques && !row.mitreAttack && !row.mitreTechniques && !row.attackTechnique).length });
    return true;
  }
  send(res, 404, { error: 'Security coverage endpoint not found.' });
  return true;
}

module.exports = { handleSbomRoutes };
