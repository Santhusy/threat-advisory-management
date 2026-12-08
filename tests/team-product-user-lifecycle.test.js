'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { readFrontendSource, readServerSource } = require('./helpers/application-source');

test('team deletion blocks live dependencies but archives historical inventory-removed findings', () => {
  const server = readServerSource();
  assert.ok(server.includes("const linkedProducts=(db.products||[]).filter(item=>String(item.teamId||'')===id)"));
  assert.ok(server.includes("productIds.has(String(item.productId||item.productMasterId||''))"));
  assert.ok(server.includes("const linkedFindings=(db.results||[]).filter(item=>String(item.teamId||'')===id)"));
  assert.ok(server.includes("String(item.verdict||'').toUpperCase()==='INVENTORY REMOVED'||!!item.inventoryRemovedAt"));
  assert.ok(server.includes('const activeFindings=linkedFindings.filter(item=>!archivedFindings.includes(item))'));
  assert.ok(server.includes('finding.historicalTeamName=team.name'));
  assert.ok(server.includes('finding.teamDeletedAt=archivedAt'));
  assert.ok(server.includes('archivedHistoricalFindings:archivedFindings.length'));
});

test('product deletion checks inventory by product ID as well as product name', () => {
  const server = readServerSource();
  assert.ok(server.includes("String(x.productId||x.productMasterId||'')===id||norm(x.product)===norm(p.name)"));
  assert.ok(server.includes('linkedInventory.length)return send(res,409'));
});

test('user deletion and membership changes protect assigned ownership', () => {
  const server = readServerSource();
  assert.ok(server.includes("const ownedProducts=(db.products||[]).filter(item=>item.spocId===id)"));
  assert.ok(server.includes("const ownedInventory=[...(db.inventory||[]),...(db.onPremInventory||[])].filter(item=>item.spocId===id)"));
  assert.ok(server.includes("const assignedFindings=(db.results||[]).filter(item=>item.assignedTo===id)"));
  assert.ok(server.includes('Cannot remove this user while they own'));
  assert.ok(server.includes('Cannot remove this user from the selected team(s)'));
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
