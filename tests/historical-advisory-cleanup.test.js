'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { handleHistoricalAdvisoryCleanupRoute, buildCleanupPreview, buildRetentionPreview, runAutomaticAdvisoryCleanup } = require('../src/routes/historical-advisory-cleanup');

test('cleanup preview separates unlinked, linked and undated advisories', () => {
  const db = {
    advisories: [
      { id: 'old-free', cve: 'CVE-2025-0001', publishedDate: '2025-04-01' },
      { id: 'old-linked', cve: 'CVE-2025-0002', publishedDate: '2025-04-02' },
      { id: 'no-date', cve: 'CVE-2025-0003' },
      { id: 'outside', cve: 'CVE-2024-0004', publishedDate: '2024-01-01' }
    ],
    results: [{ id: 'finding-1', advisoryId: 'old-linked', cve: 'CVE-2025-0002', status: 'Verified Patched' }]
  };
  assert.deepEqual(buildCleanupPreview(db, '2025-04-01', '2025-04-30'), {
    totalInRange: 2, eligible: 1, protected: 1, missingDate: 1, from: '2025-04-01', to: '2025-04-30'
  });
});

test('cleanup delete removes only unlinked advisories and records an audit event', async () => {
  const db = {
    advisories: [
      { id: 'free', cve: 'CVE-2025-0001', publishedDate: '2025-04-01' },
      { id: 'linked', cve: 'CVE-2025-0002', publishedDate: '2025-04-02' },
      { id: 'undated', cve: 'CVE-2025-0003' }
    ],
    results: [{ id: 'finding-1', advisoryId: 'linked', cve: 'CVE-2025-0002', status: 'Closed' }],
    auditLog: []
  };
  let response;
  let saved = false;
  const handled = await handleHistoricalAdvisoryCleanupRoute({
    req: { method: 'POST' },
    res: {},
    u: { pathname: '/api/admin/advisory-cleanup/delete' },
    a: { user: { role: 'superadmin', id: 'admin-1', username: 'root' } },
    body: async () => ({ dateFrom: '2025-04-01', dateTo: '2025-04-30', confirmation: 'DELETE' }),
    send: (_res, status, payload) => { response = { status, payload }; },
    requireRole: (_a, _res, roles) => roles.includes('superadmin'),
    db,
    saveDb: () => { saved = true; },
    crypto: { randomUUID: () => 'audit-1' }
  });
  assert.equal(handled, true);
  assert.equal(response.status, 200);
  assert.equal(response.payload.deleted, 1);
  assert.equal(response.payload.protected, 1);
  assert.deepEqual(db.advisories.map(item => item.id), ['linked', 'undated']);
  assert.equal(db.results.length, 1);
  assert.equal(db.auditLog[0].id, 'audit-1');
  assert.equal(db.auditLog[0].deletedCount, 1);
  assert.equal(saved, true);
});

test('cleanup requires Super Admin authorization and explicit confirmation', async () => {
  const db = { advisories: [], results: [], auditLog: [] };
  let response;
  await handleHistoricalAdvisoryCleanupRoute({
    req: { method: 'POST' }, res: {}, u: { pathname: '/api/admin/advisory-cleanup/delete' },
    a: { user: { role: 'superadmin' } },
    body: async () => ({ dateFrom: '2025-01-01', dateTo: '2025-01-31', confirmation: '' }),
    send: (_res, status, payload) => { response = { status, payload }; },
    requireRole: (_a, _res, roles) => roles.includes('superadmin'),
    db, saveDb: () => {}, crypto: { randomUUID: () => 'unused' }
  });
  assert.equal(response.status, 400);
  assert.match(response.payload.error, /Type DELETE/);
  assert.equal(db.advisories.length, 0);
});


test('automatic retention uses first-seen age and preserves linked and undated records', () => {
  const now = new Date('2026-12-11T12:00:00.000Z');
  const db = {
    advisories: [
      { id: 'expired-free', cve: 'CVE-2025-1001', firstSeenAt: '2026-11-01T00:00:00.000Z' },
      { id: 'expired-linked', cve: 'CVE-2025-1002', firstSeenAt: '2026-11-01T00:00:00.000Z' },
      { id: 'newly-imported-old-cve', cve: 'CVE-2019-1003', firstSeenAt: '2026-12-10T00:00:00.000Z', publishedDate: '2019-01-01' },
      { id: 'legacy-no-first-seen', cve: 'CVE-2020-1004', publishedDate: '2020-01-01' }
    ],
    results: [{ id: 'finding-1', advisoryId: 'expired-linked', cve: 'CVE-2025-1002', status: 'Closed' }],
    auditLog: []
  };
  const preview = buildRetentionPreview(db, 10, now);
  assert.deepEqual({ eligible: preview.eligible, protected: preview.protected, missingFirstSeenAt: preview.missingFirstSeenAt },
    { eligible: 1, protected: 1, missingFirstSeenAt: 1 });
  let saved = false;
  const summary = runAutomaticAdvisoryCleanup({
    db, settings: { advisoryRetention: { enabled: true, retentionDays: 10 } },
    saveDb: () => { saved = true; }, crypto: { randomUUID: () => 'retention-audit' }, now
  });
  assert.equal(summary.deleted, 1);
  assert.deepEqual(db.advisories.map(item => item.id), ['expired-linked', 'newly-imported-old-cve', 'legacy-no-first-seen']);
  assert.equal(db.auditLog[0].id, 'retention-audit');
  assert.equal(saved, true);
});

test('automatic retention is a no-op when disabled', () => {
  const db = { advisories: [{ id: 'keep' }], results: [], auditLog: [] };
  const summary = runAutomaticAdvisoryCleanup({
    db, settings: { advisoryRetention: { enabled: false, retentionDays: 10 } },
    saveDb: () => assert.fail('disabled cleanup must not save'), crypto: { randomUUID: () => 'unused' }
  });
  assert.equal(summary.skipped, true);
  assert.equal(db.advisories.length, 1);
});


test('automatic cleanup preserves every pre-existing audit event beyond 5000 entries',()=>{
 const auditLog=Array.from({length:5001},(_,index)=>({id:'existing-'+index,event:'Existing audit event'}));
 const db={advisories:[],results:[],auditLog};
 const summary=runAutomaticAdvisoryCleanup({
  db,settings:{advisoryRetention:{enabled:true,retentionDays:10}},
  saveDb:()=>{},crypto:{randomUUID:()=>'automatic-cleanup-event'},
  now:new Date('2026-12-22T00:00:00.000Z')
 });
 assert.equal(summary.deleted,0);
 assert.equal(db.auditLog.length,5002);
 for(let index=0;index<5001;index++)assert.ok(db.auditLog.some(event=>event.id==='existing-'+index));
});

test('manual cleanup preserves every pre-existing audit event beyond 5000 entries',async()=>{
 const auditLog=Array.from({length:5001},(_,index)=>({id:'existing-'+index,event:'Existing audit event'}));
 const db={advisories:[{id:'expired',cve:'CVE-2025-5001',publishedDate:'2025-04-01'}],results:[],auditLog};
 let response;
 await handleHistoricalAdvisoryCleanupRoute({
  req:{method:'POST'},res:{},u:{pathname:'/api/admin/advisory-cleanup/delete'},
  a:{user:{role:'superadmin',id:'admin-1',username:'root'}},
  body:async()=>({dateFrom:'2025-04-01',dateTo:'2025-04-30',confirmation:'DELETE'}),
  send:(_res,status,payload)=>{response={status,payload};},
  requireRole:()=>true,db,saveDb:()=>{},crypto:{randomUUID:()=>'manual-cleanup-event'}
 });
 assert.equal(response.status,200);
 assert.equal(response.payload.deleted,1);
 assert.equal(db.auditLog.length,5002);
 for(let index=0;index<5001;index++)assert.ok(db.auditLog.some(event=>event.id==='existing-'+index));
});
