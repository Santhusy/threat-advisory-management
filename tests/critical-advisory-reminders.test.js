'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const {queueCriticalAdvisoryReminders}=require('../src/services/critical-advisory-reminders');

test('queues a due critical milestone reminder to the assigned owner once',()=>{
 const db={criticalAdvisories:[{id:'case-1',cve:'CVE-2026-1',component:'OpenSSL',clockStartAt:'2026-12-09T08:00:00.000Z',t0At:'2026-12-09T08:00:00.000Z',assignedTo:'u1',products:[{product:'Console'}],events:[],milestones:[{id:'identify-component',label:'Identify component',owner:'ART duty officer',dueAt:'2026-12-09T08:30:00.000Z',status:'Pending'}]}]};
 const users=[{id:'u1',email:'owner@example.com',active:true}];
 const queued=[];
 const queueEmail=(...args)=>{queued.push(args);return true};
 const first=queueCriticalAdvisoryReminders({db,users,queueEmail,now:new Date('2026-12-09T08:31:00.000Z')});
 assert.deepEqual(first,{queued:1,cases:1});
 assert.equal(queued[0][0].id,'u1');
 assert.equal(queued[0][1],'critical-reminder');
 assert.ok(db.criticalAdvisories[0].milestones[0].reminderQueuedAt);
 const second=queueCriticalAdvisoryReminders({db,users,queueEmail,now:new Date('2026-12-09T09:00:00.000Z')});
 assert.deepEqual(second,{queued:0,cases:0});
 assert.equal(queued.length,1);
});

test('overdue engineering assessment queues an escalation to the assigned Engineering SPOC head',()=>{
 const item={id:'case-2',cve:'CVE-2026-2',component:'Node.js',clockStartAt:'2026-12-09T08:00:00.000Z',t0At:'2026-12-09T08:00:00.000Z',assignedTo:'u1',approvalAssignments:{engineeringSPOCHead:'u2'},products:[],events:[],milestones:[{id:'engineering-assessment',label:'Engineering impact assessment',owner:'Engineering SPOC',dueAt:'2026-12-09T11:00:00.000Z',status:'Pending'}]};
 const db={criticalAdvisories:[item]};
 const users=[{id:'u1',email:'spoc@example.com',active:true},{id:'u2',email:'engineering-head@example.com',active:true}];
 const queued=[];
 const result=queueCriticalAdvisoryReminders({db,users,queueEmail:(...args)=>{queued.push(args);return true},now:new Date('2026-12-09T11:05:00.000Z')});
 assert.equal(result.queued,2);
 assert.deepEqual(queued.map(row=>row[0].id).sort(),['u1','u2']);
 assert.equal(item.escalationStatus,'Escalation queued');
 assert.equal(item.events[0].type,'Engineering assessment escalation queued');
});

test('does not queue reminders before due time or without an active email owner',()=>{
 const db={criticalAdvisories:[{id:'case-3',assignedTo:'inactive',events:[],milestones:[{id:'start-response',label:'Start response',dueAt:'2026-12-09T12:00:00.000Z',status:'Pending'}]}]};
 let calls=0;
 const queueEmail=()=>{calls++;return true};
 assert.equal(queueCriticalAdvisoryReminders({db,users:[{id:'inactive',email:'inactive@example.com',active:false}],queueEmail,now:new Date('2026-12-09T11:59:00.000Z')}).queued,0);
 assert.equal(queueCriticalAdvisoryReminders({db,users:[{id:'inactive',email:'inactive@example.com',active:false}],queueEmail,now:new Date('2026-12-09T12:01:00.000Z')}).queued,0);
 assert.equal(calls,0);
});
