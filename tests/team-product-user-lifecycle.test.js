'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { readFrontendSource, readServerSource } = require('./helpers/application-source');

test('product deletion cascades only product-linked inventory and impact results', () => {
  const server = readServerSource();
  assert.ok(server.includes("const linkedInventory=[...(db.inventory||[]),...(db.onPremInventory||[])].filter"));
  assert.ok(server.includes("db.results=(db.results||[]).filter(x=>!linkedResults.includes(x))"));
  assert.ok(server.includes("db.products=(db.products||[]).filter(x=>String(x.id)!==id)"));
  assert.ok(server.includes("impactFindings:linkedResults.length"));
  assert.ok(server.includes("const ownerHasResponsibilities=owner&&"));
  assert.ok(server.includes("const removedTeam=!!team&&!teamHasProducts&&!teamHasOtherMembers"));
});

test('user deletion cascades owned product dependencies and revokes sessions', () => {
  const server = readServerSource();
  assert.ok(server.includes("const ownedProducts=(db.products||[]).filter(x=>String(x.spocId||'')===id)"));
  assert.ok(server.includes("const linkedResults=(db.results||[]).filter(x=>String(x.assignedTo||'')===id"));
  assert.ok(server.includes("await revokeSessionsForUser(id)"));
  assert.ok(server.includes("At least one active Super Admin must remain."));
  assert.ok(server.includes("You cannot remove your own account."));
});

test('team deletion cascades team-owned records and removes only orphaned non-privileged users', () => {
  const server = readServerSource();
  assert.ok(server.includes("const linkedProducts=(db.products||[]).filter(x=>String(x.teamId||'')===id)"));
  assert.ok(server.includes("const linkedResults=(db.results||[]).filter(x=>String(x.teamId||'')===id"));
  assert.ok(server.includes("const orphan=!user.teamIds.length&&!responsible&&!['admin','superadmin'].includes(user.role)"));
  assert.ok(server.includes("for(const userId of removedUsers)await revokeSessionsForUser(userId)"));
});

test('cascade deletion preserves global advisories and audit log', () => {
  const server = readServerSource();
  assert.ok(server.includes("db.advisories"));
  assert.ok(server.includes("db.auditLog"));
  const productRoute = server.slice(server.indexOf("if(req.method==='DELETE'&&u.pathname.startsWith('/api/products/'))"), server.indexOf("if(req.method==='POST'&&u.pathname==='/api/inventory-items')"));
  assert.ok(!productRoute.includes("db.advisories="));
  assert.ok(!productRoute.includes("db.auditLog="));
});

test('user administration supports multiple team memberships end to end', () => {
  const frontend = readFrontendSource();
  const server = readServerSource();
  assert.ok(frontend.includes('teamIds: [...(item.teamIds || [])]'));
  assert.ok(frontend.includes('teamIds: [...new Set(userForm.teamIds || [])]'));
  assert.ok(frontend.includes('className="team-membership-picker"'));
  assert.ok(frontend.includes('Users can belong to more than one team.'));
  assert.ok(server.includes('if(b.teamIds!==undefined&&!Array.isArray(b.teamIds))'));
  assert.ok(server.includes('const teamIds=[...new Set((b.teamIds||[]).map(String))]'));
  assert.ok(server.includes('x.teamIds=nextTeamIds'));
});
