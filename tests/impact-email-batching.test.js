'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { groupImpactEmailOutboxItems, summarizeAffectedEmailBatch } = require('../src/services/impact-email-batching');

test('affected finding emails are consolidated into one summary per owner', () => {
  const groups = groupImpactEmailOutboxItems([
    { id: 'm1', type: 'affected', userId: 'owner-1', subject: 'New CVE: CVE-2026-1', text: 'Product: Browser\nComponent: Google Chrome\nInventory version: 120\nEnvironment: SaaS\nAdvisory: CVE-2026-1' },
    { id: 'm2', type: 'affected', userId: 'owner-1', subject: 'New CVE: CVE-2026-2', text: 'Product: Browser\nComponent: Google Chrome\nInventory version: 120\nEnvironment: SaaS\nAdvisory: CVE-2026-2' },
    { id: 'm3', type: 'affected', userId: 'owner-2', subject: 'New CVE: CVE-2026-3', text: 'Product: API\nComponent: nginx\nInventory version: 1.2\nEnvironment: Production\nAdvisory: CVE-2026-3' },
    { id: 'm4', type: 'critical-advisory-reminder', userId: 'owner-1', subject: 'Reminder', text: 'Reminder body' }
  ]);

  assert.equal(groups.length, 3);
  const ownerOne = groups.find(group => group.type === 'affected' && group.userId === 'owner-1');
  assert.equal(ownerOne.items.length, 2);
  const summary = summarizeAffectedEmailBatch(ownerOne.items);
  assert.match(summary.subject, /2 findings across 1 component track/);
  assert.match(summary.text, /CVE-2026-1/);
  assert.match(summary.text, /CVE-2026-2/);

  const ownerTwo = groups.find(group => group.type === 'affected' && group.userId === 'owner-2');
  assert.equal(ownerTwo.items.length, 1);
  assert.deepEqual(summarizeAffectedEmailBatch(ownerTwo.items), {
    subject: 'New CVE: CVE-2026-3',
    text: ownerTwo.items[0].text
  });
  assert.ok(groups.some(group => group.type === 'single' && group.items[0].id === 'm4'));
});
