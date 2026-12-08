'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { archiveInventoryFindings } = require('../src/services/inventory-removal');

test('archives only findings linked to the removed inventory item and retains audit history', () => {
  const linked = { id: 'finding-1', inventoryItemId: 'inventory-1', verdict: 'IMPACTED', status: 'In Progress', notes: 'Patch investigation started.' };
  const unrelated = { id: 'finding-2', inventoryItemId: 'inventory-2', verdict: 'IMPACTED', status: 'Open' };
  const db = { results: [linked, unrelated], auditLog: [] };
  const events = [];
  const appendAudit = (result, event, details) => events.push({ resultId: result.id, event, details });

  const archived = archiveInventoryFindings(db, { id: 'inventory-1' }, appendAudit);

  assert.equal(archived, 1);
  assert.equal(linked.verdict, 'INVENTORY REMOVED');
  assert.equal(linked.status, 'N/A');
  assert.ok(linked.inventoryRemovedAt);
  assert.match(linked.notes, /retained for audit history/);
  assert.equal(unrelated.verdict, 'IMPACTED');
  assert.equal(unrelated.status, 'Open');
  assert.equal(events.length, 1);
  assert.equal(events[0].resultId, linked.id);
  assert.equal(events[0].event, 'Inventory component removed');
  assert.equal(events[0].details.previousStatus, 'In Progress');
  assert.equal(events[0].details.status, 'N/A');
});

test('repeated inventory archival does not create duplicate audit events', () => {
  const linked = { id: 'finding-1', inventoryItemId: 'inventory-1', verdict: 'IMPACTED', status: 'Open' };
  const events = [];
  const appendAudit = (...args) => events.push(args);
  const db = { results: [linked] };

  assert.equal(archiveInventoryFindings(db, { id: 'inventory-1' }, appendAudit), 1);
  assert.equal(archiveInventoryFindings(db, { id: 'inventory-1' }, appendAudit), 0);
  assert.equal(events.length, 1);
});

test('missing inventory identifiers do not modify findings', () => {
  const linked = { id: 'finding-1', inventoryItemId: 'inventory-1', verdict: 'IMPACTED', status: 'Open' };
  const db = { results: [linked] };
  assert.equal(archiveInventoryFindings(db, {}, () => assert.fail('Audit should not be called')), 0);
  assert.equal(linked.verdict, 'IMPACTED');
  assert.equal(linked.status, 'Open');
});
