'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createPostgresStateStore } = require('../src/storage/postgres-state-store');
const { prepareSnapshot } = require('../src/storage/relational-workspace-store');

test('relational snapshot removes duplicate primary and membership keys before PostgreSQL upserts', () => {
  const prepared = prepareSnapshot({
    users: [
      { id: 'u1', username: 'analyst', teamIds: ['t1', 't1', 't2', 't2'] },
      { id: 'u1', username: 'analyst-updated', teamIds: ['t2'] }
    ],
    teams: [{ id: 't1' }, { id: 't1', name: 'Infrastructure' }],
    workspace: {
      products: [{ id: 'p1', name: 'Old' }, { id: 'p1', name: 'Current' }],
      inventory: [{ id: 'i1', component: 'Old' }],
      onPremInventory: [{ id: 'i1', component: 'Current' }],
      advisories: [{ id: 'a1', cve: 'CVE-2026-0001' }, { id: 'a1', cve: 'CVE-2026-0002' }],
      results: [{ id: 'r1', verdict: 'OLD' }, { id: 'r1', verdict: 'CURRENT' }],
      auditLog: [{ id: 'e1', event: 'old' }, { id: 'e1', event: 'current' }],
      reportSnapshots: [{ date: '2026-12-08' }, { date: '2026-12-08', capturedAt: 'latest' }]
    }
  });
  const keys = rows => rows.map(row => row.id || row.date);
  assert.deepEqual(keys(prepared.records.users), ['u1']);
  assert.equal(prepared.records.users[0].payload.username, 'analyst-updated');
  assert.deepEqual(keys(prepared.records.teams), ['t1']);
  assert.equal(prepared.records.teams[0].payload.name, 'Infrastructure');
  assert.deepEqual(prepared.records.memberships.map(row => row.user_id + ':' + row.team_id), ['u1:t2']);
  assert.deepEqual(keys(prepared.records.products), ['p1']);
  assert.deepEqual(keys(prepared.records.inventory), ['i1']);
  assert.equal(prepared.records.inventory[0].scope, 'onprem');
  assert.deepEqual(keys(prepared.records.advisories), ['a1']);
  assert.deepEqual(keys(prepared.records.results), ['r1']);
  assert.deepEqual(keys(prepared.records.auditEvents), ['e1']);
  assert.deepEqual(keys(prepared.records.reportSnapshots), ['2026-12-08']);
});

function createFakeClient(seed = {}, options = {}) {
  const rows = new Map(Object.entries(seed));
  let failNextWrite = false;
  let transientFailure = null;
  let ended = false;
  const sessions = new Map();
  const relational = {
    users:new Map(),teams:new Map(),memberships:new Map(),products:new Map(),
    inventory:new Map(),advisories:new Map(),results:new Map(),
    auditEvents:new Map(),reportSnapshots:new Map(),meta:new Map(),migrations:new Set()
  };
  const jsonCalls = [];
  const parseJson = value => {
    const raw = value && typeof value === 'object' && typeof value.__jsonValue === 'string'
      ? value.__jsonValue
      : value;
    return Array.isArray(raw) ? raw : JSON.parse(String(raw || '[]'));
  };
  const upsertRecords = (target, value, key='id') => {
    for (const item of parseJson(value)) target.set(String(item[key]), item);
  };
  const deleteMissing = (target, value, key='id') => {
    const keep = new Set(Array.isArray(value) ? value.map(String) : []);
    for (const itemKey of target.keys()) if (!keep.has(String(itemKey))) target.delete(itemKey);
  };

  const client = async (strings, ...values) => {
    if (transientFailure) {
      const error = transientFailure;
      transientFailure = null;
      throw error;
    }
    const query = strings.join('?').replace(/\s+/g, ' ').trim().toLowerCase();
    if (query.startsWith('select 1 as connected')) return [{ connected: 1 }];
    if (query.startsWith('select now()::text as database_time')) {
      if (options.hangHealth) return new Promise(() => {});
      return [{
        database_time: new Date().toISOString(),
        database_name: 'threavise_test',
        database_role: 'threavise_app',
        compute_started_at: new Date(Date.now() - 60000).toISOString(),
        max_connections: 112,
        is_replica: false,
        connection_count: 1
      }];
    }
    if (query.startsWith('create table') || query.startsWith('create index') || query.startsWith('alter table')) return [];
    if (query.startsWith('select migration_key from threavise_schema_migrations')) {
      return relational.migrations.has('001-relational-workspace') ? [{migration_key:'001-relational-workspace'}] : [];
    }
    if (query.startsWith('insert into threavise_schema_migrations')) {
      relational.migrations.add('001-relational-workspace'); return [];
    }
    const relationalTables = [
      ['threavise_users','users'],['threavise_teams','teams'],
      ['threavise_products','products'],['threavise_inventory_components','inventory'],
      ['threavise_advisories','advisories'],['threavise_impact_results','results'],
      ['threavise_audit_events','auditEvents'],['threavise_report_snapshots','reportSnapshots']
    ];
    if (query.startsWith('select count(*)::integer as total from threavise_inventory_components')) return [{total:relational.inventory.size}];
    if (query.startsWith('select count(*)::integer as total from threavise_impact_results')) return [{total:relational.results.size}];
    if (query.startsWith('select p.payload, count(i.id)::integer as inventory_count')) {
      return [...relational.products.values()].map(product=>({
        payload:product.payload,
        inventory_count:[...relational.inventory.values()].filter(item=>item.scope==='product'&&(item.product_id===product.id||(!item.product_id&&String(item.product_name).toLowerCase()===String(product.name).toLowerCase()))).length
      }));
    }
    for (const [table,key] of relationalTables) {
      if (key === 'results' && query.startsWith('select payload from '+table+' where inventory_item_id = any')) {
        const [inventoryIds, includeAll, teamIds] = values;
        const allowedIds = new Set((Array.isArray(inventoryIds) ? inventoryIds : []).map(String));
        const allowedTeams = new Set((Array.isArray(teamIds) ? teamIds : []).map(String));
        return [...relational.results.values()]
          .filter(row => allowedIds.has(String(row.inventory_item_id || '')) &&
            (includeAll === true || allowedTeams.has(String(row.team_id || ''))))
          .sort((a,b)=>(b.ordinal||0)-(a.ordinal||0))
          .map(row=>({payload:row.payload}));
      }
      if (query.startsWith('insert into '+table)) { upsertRecords(relational[key],values[0],key==='reportSnapshots'?'date':'id'); return []; }
      if (key === 'inventory' && query.startsWith('delete from '+table+' where id = any')) {
        const ids = new Set((Array.isArray(values[0]) ? values[0] : []).map(String));
        const removed = [];
        for (const id of ids) if (relational.inventory.delete(id)) removed.push({id});
        return removed;
      }
      if (query.startsWith('delete from '+table)) { deleteMissing(relational[key],values[0],key==='reportSnapshots'?'date':'id'); return []; }
      if (query.startsWith('select payload from '+table)) {
        const sorted=[...relational[key].values()].sort((a,b)=>(a.ordinal||0)-(b.ordinal||0));
        if(query.includes(' where ') && query.includes(' limit ? offset ?')) {
          const pageSize=Number(values.at(-2))||200,offset=Number(values.at(-1))||0;
          return sorted.slice(offset,offset+pageSize).map(row=>({payload:row.payload}));
        }
        return sorted.map(row=>({payload:row.payload}));
      }
    }
    if (query.startsWith('insert into threavise_user_teams')) { for(const row of parseJson(values[0]))relational.memberships.set(String(row.user_id)+'|'+String(row.team_id),row); return []; }
    if (query.startsWith('delete from threavise_user_teams')) {
      const keep=new Set(parseJson(values[0]).map(x=>String(x.user_id)+'|'+String(x.team_id)));
      for(const [key,row] of relational.memberships)if(!keep.has(String(row.user_id)+'|'+String(row.team_id)))relational.memberships.delete(key);
      return [];
    }
    if (query.startsWith('insert into threavise_workspace_meta')) { relational.meta.set('workspace',parseJson(values[0])); return []; }
    if (query.startsWith('select payload from threavise_workspace_meta')) {
      const payload=relational.meta.get('workspace'); return payload===undefined?[]:[{payload}];
    }
    if (query.startsWith('select scope, payload from threavise_inventory_components')) {
      let selected=[...relational.inventory.values()];
      if(query.includes(' where ')){
        const [includeAll,teamIds,allIds,ids]=values;
        const allowedTeams=new Set((Array.isArray(teamIds)?teamIds:[]).map(String));
        const allowedIds=new Set((Array.isArray(ids)?ids:[]).map(String));
        selected=selected.filter(row=>(includeAll===true||allowedTeams.has(String(row.team_id||'')))&&
          (allIds===true||allowedIds.has(String(row.id||''))));
      }
      return selected.sort((a,b)=>(a.ordinal||0)-(b.ordinal||0)).map(row=>({scope:row.scope,payload:row.payload}));
    }
    if (query.startsWith('select state_key, payload')) {
      return [...rows.entries()].map(([state_key, payload]) => ({ state_key, payload }));
    }
    if (query.startsWith('insert into threavise_app_sessions')) {
      sessions.set(String(values[0]), {
        user_id: String(values[1]),
        expires_at: values[2],
        last_activity_at: values[3] || new Date()
      });
      return [];
    }
    if (query.startsWith('select user_id, expires_at, last_activity_at from threavise_app_sessions')) {
      const record = sessions.get(String(values[0]));
      if (!record || new Date(record.expires_at).getTime() <= Date.now()) return [];
      return [{ ...record }];
    }
    if (query.startsWith('delete from threavise_app_sessions where token_hash')) {
      sessions.delete(String(values[0]));
      return [];
    }
    if (query.startsWith('delete from threavise_app_sessions where user_id')) {
      for (const [key, record] of sessions) if (record.user_id === String(values[0])) sessions.delete(key);
      return [];
    }
    if (query.startsWith('insert into threavise_app_state')) {
      if (failNextWrite) {
        failNextWrite = false;
        throw new Error('simulated database write failure');
      }
      rows.set(String(values[0]), parseJson(values[1]));
      return [];
    }
    throw new Error('Unexpected SQL in test: ' + query);
  };

  if (options.jsonHelper) {
    client.json = value => {
      jsonCalls.push(value);
      return { __jsonValue: JSON.stringify(value) };
    };
  }
  client.begin = async callback => callback(client);
  client.end = async () => { ended = true; };
  client.setFailNextWrite = () => { failNextWrite = true; };
  client.failNextQuery = error => { transientFailure = error || Object.assign(new Error('terminating connection due to administrator command'), { code: '57P01' }); };
  client.rows = rows;
  client.sessions = sessions;
  client.relational = relational;
  client.jsonCalls = jsonCalls;
  client.wasEnded = () => ended;
  return client;
}

test('PostgreSQL storage imports JSON-backed state only when the database key is absent', async () => {
  const client = createFakeClient({ users: [{ id: 'from-db' }] });
  const store = createPostgresStateStore({
    connectionString: 'postgresql://test.invalid/threavise_test',
    createClient: () => client
  });

  const result = await store.initialize({
    workspace: { advisories: [{ id: 'json-advisory' }] },
    users: [{ id: 'from-json' }],
    teams: [{ id: 'team-1' }]
  });

  assert.deepEqual(store.get('users'), [{ id: 'from-db' }]);
  assert.deepEqual(store.get('workspace').advisories, [{ id: 'json-advisory' }]);
  assert.deepEqual(store.get('workspace').results, []);
  assert.deepEqual(store.get('workspace').inventory, []);
  assert.deepEqual(store.get('teams'), [{ id: 'team-1' }]);
  assert.deepEqual(client.rows.get('teams'), [{ id: 'team-1' }], 'legacy team state must mirror the normalized teams table');
  assert.deepEqual(client.rows.get('workspace').advisories, [{ id: 'json-advisory' }], 'legacy workspace state must mirror normalized workspace collections');
  assert.deepEqual(client.rows.get('workspace').products, []);
  assert.deepEqual(result.importedKeys.sort(), ['teams', 'workspace']);
  assert.equal(client.rows.size, 3);
});


test('relational migration binds JSON collections as JSON values for pooled Postgres connections', async () => {
  const client = createFakeClient({}, { jsonHelper: true });
  const store = createPostgresStateStore({
    connectionString: 'postgresql://test.invalid/threavise_test',
    createClient: () => client
  });

  const result = await store.initialize({
    users: [{ id: 'user-json', username: 'analyst', teamIds: ['team-json'] }],
    teams: [{ id: 'team-json', name: 'Infrastructure' }],
    workspace: {
      products: [{ id: 'product-json', name: 'IT-INFRA' }],
      inventory: [{ id: 'inventory-json', productId: 'product-json', product: 'IT-INFRA', component: 'OpenSSL' }],
      advisories: [{ id: 'advisory-json', cve: 'CVE-2026-12345', component: 'OpenSSL' }],
      results: [{ id: 'result-json', advisoryId: 'advisory-json', cve: 'CVE-2026-12345', verdict: 'IMPACTED' }],
      auditLog: [{ id: 'audit-json', event: 'created' }],
      reportSnapshots: [{ date: '2026-12-07', capturedAt: '2026-12-07T00:00:00Z' }]
    }
  });

  assert.deepEqual(result.documents.workspace.advisories, [
    { id: 'advisory-json', cve: 'CVE-2026-12345', component: 'OpenSSL' }
  ]);
  assert.equal(client.relational.users.size, 1);
  assert.equal(client.relational.teams.size, 1);
  assert.equal(client.relational.products.size, 1);
  assert.equal(client.relational.inventory.size, 1);
  assert.equal(client.relational.advisories.size, 1);
  assert.equal(client.relational.results.size, 1);
  assert.ok(client.jsonCalls.some(Array.isArray), 'arrays must be passed through the explicit JSON helper');
  assert.ok(client.jsonCalls.some(value => value && !Array.isArray(value) && typeof value === 'object'),
    'workspace metadata and migration counts must use the explicit JSON helper too');
  await store.close();
});

test('an empty PostgreSQL database cannot silently replace a missing workspace backup', async () => {
  const client = createFakeClient();
  const store = createPostgresStateStore({
    connectionString: 'postgresql://test.invalid/threavise_test',
    createClient: () => client
  });

  await assert.rejects(
    store.initialize({ users: [], workspace: { results: [] } }, {
      requiredSourceKeys: ['workspace'],
      availableSourceKeys: []
    }),
    /local JSON source is missing/
  );
  assert.equal(client.rows.size, 0);
});

test('new empty installations require an explicit allow-empty setting', async () => {
  const client = createFakeClient();
  const store = createPostgresStateStore({
    connectionString: 'postgresql://test.invalid/threavise_test',
    createClient: () => client
  });

  const result = await store.initialize({ workspace: { results: [] }, users: [] }, {
    requiredSourceKeys: ['workspace'],
    availableSourceKeys: [],
    allowEmpty: true
  });
  assert.deepEqual(result.importedKeys.sort(), ['users', 'workspace']);
});

test('PostgreSQL writes are queued, transaction-flushed, and readable from the cache', async () => {
  const client = createFakeClient();
  const store = createPostgresStateStore({
    connectionString: 'postgresql://test.invalid/threavise_test',
    createClient: () => client
  });

  await store.initialize({ workspace: { results: [] } });
  const updated = { results: [{ id: 'finding-1' }] };
  store.set('workspace', updated);

  assert.equal(store.hasPendingWrites(), true);
  assert.deepEqual(store.get('workspace'), updated);
  await store.flush();

  assert.deepEqual(client.relational.results.get('finding-1')?.payload, updated.results[0]);
  assert.equal(store.hasPendingWrites(), false);
  assert.equal(store.getStatus().lastError, '');
});

test('failed PostgreSQL writes stay queued and can be retried without losing the newest value', async () => {
  const client = createFakeClient();
  const store = createPostgresStateStore({
    connectionString: 'postgresql://test.invalid/threavise_test',
    createClient: () => client
  });

  await store.initialize({ settings: { refreshMinutes: 15 } });
  client.setFailNextWrite();
  store.set('settings', { refreshMinutes: 30 });

  await assert.rejects(store.flush(), /simulated database write failure/);
  assert.equal(store.hasPendingWrites(), true);
  assert.match(store.getStatus().lastError, /simulated database write failure/);

  await store.flush();
  assert.deepEqual(client.rows.get('settings'), { refreshMinutes: 30 });
  assert.equal(store.hasPendingWrites(), false);
  assert.equal(store.getStatus().lastError, '');
  await store.close();
  assert.equal(client.wasEnded(), true);
});

test('the application keeps JSON-file storage when DATABASE_URL is not configured', async () => {
  const store = createPostgresStateStore({ connectionString: '' });
  const initial = { users: [{ id: 'local-user' }] };
  const result = await store.initialize(initial);

  assert.equal(store.enabled, false);
  assert.deepEqual(result.documents, initial);
  assert.deepEqual(store.getStatus(), {
    mode: 'json',
    initialized: false,
    pendingDocuments: 0,
    importedKeys: [],
    impactJobs: []
  });
});

test('PostgreSQL-backed sessions are shared across application instances and revocable', async () => {
  const client = createFakeClient();
  const firstInstance = createPostgresStateStore({
    connectionString: 'postgresql://test.invalid/threavise_test',
    createClient: () => client
  });
  const secondInstance = createPostgresStateStore({
    connectionString: 'postgresql://test.invalid/threavise_test',
    createClient: () => client
  });

  await firstInstance.initialize({});
  await secondInstance.initialize({});
  const expiry = Date.now() + 60_000;
  const lastActivityAt = Date.now() - 500;
  await firstInstance.upsertSession('token-hash-one', 'user-1', expiry, lastActivityAt);
  await firstInstance.upsertSession('token-hash-two', 'user-2', expiry);

  assert.deepEqual(await secondInstance.getSession('token-hash-one'), {
    userId: 'user-1',
    expiresAt: new Date(expiry).getTime(),
    lastActivityAt: new Date(lastActivityAt).getTime()
  });
  const refreshedActivityAt = Date.now();
  await secondInstance.upsertSession('token-hash-one', 'user-1', expiry, refreshedActivityAt);
  assert.equal((await firstInstance.getSession('token-hash-one')).lastActivityAt, refreshedActivityAt);

  await secondInstance.deleteSession('token-hash-one');
  assert.equal(await firstInstance.getSession('token-hash-one'), null);
  assert.notEqual(await firstInstance.getSession('token-hash-two'), null);

  await secondInstance.deleteSessionsForUser('user-2');
  assert.equal(await firstInstance.getSession('token-hash-two'), null);
});


test('PostgreSQL idle-compute disconnects are retried and health checks use a dedicated client without exposing credentials', async () => {
  const clients = [];
  const store = createPostgresStateStore({
    connectionString: 'postgresql://threavise_app:do-not-expose@pooler.postgres.example.test/threavise_test?sslmode=require',
    createClient: () => {
      const client = createFakeClient();
      clients.push(client);
      return client;
    }
  });

  await store.initialize({ workspace: { results: [] } });
  await store.upsertSession('session-hash', 'user-1', Date.now() + 60_000);

  clients[0].failNextQuery(Object.assign(
    new Error('terminating connection due to administrator command'),
    { code: '57P01' }
  ));
  const session = await store.getSession('session-hash');
  assert.equal(session.userId, 'user-1');

  const health = await store.checkHealth();
  assert.equal(clients.length, 2, 'health probe must use a dedicated client');
  assert.equal(clients[1].wasEnded(), true, 'dedicated health client must be closed after the probe');
  assert.equal(health.connected, true);
  assert.equal(health.target.host, 'pooler.postgres.example.test');
  assert.equal(health.target.database, 'threavise_test');
  assert.equal(health.target.role, 'threavise_app');
  assert.equal(health.target.pooled, true);
  assert.equal(health.server.database_role, 'threavise_app');
  assert.equal(health.server.is_replica, false);
  assert.equal(health.reconnectCount, 1);
  assert.equal(JSON.stringify(health).includes('do-not-expose'), false);
  assert.equal(store.getStatus().lastError, '');
});

test('a stalled health probe times out, closes its isolated client and leaves the application pool separate', async () => {
  const clients = [];
  const store = createPostgresStateStore({
    connectionString: 'postgresql://threavise_app:test-secret@db.postgres.example.test/threavise_test',
    createClient: () => {
      const client = createFakeClient({}, { hangHealth: true });
      clients.push(client);
      return client;
    }
  });

  await store.initialize({ workspace: { results: [] } });
  await assert.rejects(
    store.checkHealth({ timeoutMs: 1000 }),
    error => error.code === 'HEALTH_CHECK_TIMEOUT'
  );
  assert.equal(clients.length, 2);
  assert.equal(clients[0].wasEnded(), false, 'the normal application pool must remain open');
  assert.equal(clients[1].wasEnded(), true, 'the timed-out probe connection must be closed');
});

test('PostgreSQL backend-process crash code 57P02 is recovered before the operation is failed', async () => {
  const client = createFakeClient();
  const store = createPostgresStateStore({
    connectionString: 'postgresql://test.invalid/threavise_test',
    createClient: () => client
  });

  await store.initialize({ workspace: { results: [] } });
  client.failNextQuery(Object.assign(
    new Error('terminating connection because of crash of another server process'),
    { code: '57P02' }
  ));

  const session = await store.getSession('missing-session');
  assert.equal(session, null);
  assert.equal(store.getStatus().reconnectCount, 1);
  assert.equal(store.getStatus().lastError, '');
});

test('a transient PostgreSQL connection drop during a queued state flush retries the idempotent write', async () => {
  const client = createFakeClient();
  const store = createPostgresStateStore({
    connectionString: 'postgresql://test.invalid/threavise_test',
    createClient: () => client
  });

  await store.initialize({ workspace: { results: [] } });
  const updated = { results: [{ id: 'after-idle-reconnect' }] };
  store.set('workspace', updated);
  client.failNextQuery(Object.assign(
    new Error('connection terminated unexpectedly'),
    { code: '08006' }
  ));

  await store.flush();
  assert.deepEqual(client.relational.results.get('after-idle-reconnect')?.payload, updated.results[0]);
  assert.equal(store.hasPendingWrites(), false);
  assert.equal(store.getStatus().reconnectCount, 1);
});


test('the inventory worker schedules its next wake from durable queue timing, not empty-queue polling', async () => {
  const store = createPostgresStateStore({ connectionString: '' });
  const job = {
    jobId: 'job-next-wake',
    jobKey: 'component-1:revision-1',
    componentId: 'component-1',
    inventoryRevision: 'revision-1',
    product: 'IT-INFRA',
    component: 'OpenSSL',
    scope: 'product',
    source: 'test',
    maxAttempts: 4
  };

  assert.equal(await store.getNextImpactJobDelay(), null);
  await store.enqueueImpactJobs([job]);
  assert.equal(await store.getNextImpactJobDelay(), 0);

  const claimed = await store.claimImpactJob('worker-test', 60000);
  assert.equal(claimed.jobId, job.jobId);
  const waitForLease = await store.getNextImpactJobDelay(60000);
  assert.ok(waitForLease > 59000 && waitForLease <= 60000);

  await store.completeImpactJob(job.jobId, 'worker-test');
  assert.equal(await store.getNextImpactJobDelay(), null);
});


test('relational product inventory and impact results queries return bounded SQL pages', async () => {
  const client = createFakeClient();
  const store = createPostgresStateStore({
    connectionString: 'postgresql://test.invalid/threavise_test',
    createClient: () => client
  });
  await store.initialize({
    users: [{ id: 'u1', username: 'analyst', teamIds: ['t1'] }],
    teams: [{ id: 't1', name: 'Infrastructure' }],
    workspace: {
      products: [{ id: 'p1', name: 'IT Infrastructure', teamId: 't1' }],
      inventory: [
        { id: 'i1', productId: 'p1', product: 'IT Infrastructure', component: 'Nginx', teamId: 't1' },
        { id: 'i2', productId: 'p1', product: 'IT Infrastructure', component: 'OpenSSL', teamId: 't1' }
      ],
      advisories: [],
      results: [
        { id: 'r1', cve: 'CVE-2026-10001', component: 'Nginx', teamId: 't1', verdict: 'IMPACTED', cvss: 9.8 },
        { id: 'r2', cve: 'CVE-2026-10002', component: 'OpenSSL', teamId: 't1', verdict: 'VERIFY MATCH', cvss: 7.5 }
      ]
    }
  });

  const products = await store.listProducts({ includeAll: true });
  assert.equal(products.products.length, 1);
  assert.equal(products.inventoryCounts.p1, 2);

  const inventory = await store.listInventory({ includeAll: true, page: 2, pageSize: 1 });
  assert.equal(inventory.total, 2);
  assert.equal(inventory.page, 2);
  assert.equal(inventory.items.length, 1);
  assert.equal(inventory.items[0].id, 'i2');

  const results = await store.listImpactResults({ includeAll: true, page: 2, pageSize: 1, sort: 'cvss', direction: 'desc' });
  assert.equal(results.total, 2);
  assert.equal(results.page, 2);
  assert.equal(results.items.length, 1);
  assert.equal(results.items[0].id, 'r2');
});


test('inventory analysis status reads fresh component and finding records from PostgreSQL with team scoping', async () => {
  const client = createFakeClient();
  const store = createPostgresStateStore({
    connectionString: 'postgresql://test.invalid/threavise_test',
    createClient: () => client
  });
  await store.initialize({
    users: [{ id: 'u1', username: 'analyst', teamIds: ['t1'] }],
    teams: [{ id: 't1', name: 'Infrastructure' }, { id: 't2', name: 'Security' }],
    workspace: {
      products: [{ id: 'p1', name: 'IT Infrastructure', teamId: 't1' }],
      inventory: [
        { id: 'i1', productId: 'p1', product: 'IT Infrastructure', component: 'PingIDM', teamId: 't1', analysisStatus: 'Completed' },
        { id: 'i2', productId: 'p1', product: 'IT Infrastructure', component: 'OpenSSL', teamId: 't2', analysisStatus: 'Pending' }
      ],
      advisories: [],
      results: [
        { id: 'r1', inventoryItemId: 'i1', cve: 'CVE-2026-10001', component: 'PingIDM', teamId: 't1', verdict: 'VERIFY MATCH' },
        { id: 'r2', inventoryItemId: 'i2', cve: 'CVE-2026-10002', component: 'OpenSSL', teamId: 't2', verdict: 'IMPACTED' }
      ]
    }
  });

  const scoped = await store.getInventoryAnalysisStatus({
    ids: ['i1', 'i2'],
    includeAll: false,
    teamIds: ['t1']
  });
  assert.deepEqual(scoped.items.map(item => item.id), ['i1']);
  assert.deepEqual(scoped.results.map(item => item.id), ['r1']);

  const elevated = await store.getInventoryAnalysisStatus({
    ids: ['i1', 'i2'],
    includeAll: true,
    teamIds: []
  });
  assert.deepEqual(elevated.items.map(item => item.id).sort(), ['i1', 'i2']);
  assert.deepEqual(elevated.results.map(item => item.id).sort(), ['r1', 'r2']);
  await store.close();
});


test('relational inventory survives a workspace snapshot that omits it; explicit removal remains available', async () => {
  const client = createFakeClient();
  const store = createPostgresStateStore({
    connectionString: 'postgresql://test.invalid/threavise_test',
    createClient: () => client
  });
  const workspace = {
    products: [{id:'p1',name:'IT-INFRA'}],
    inventory: [{id:'i1',productId:'p1',product:'IT-INFRA',component:'PingIDM',teamId:'t1'}],
    advisories: [],
    results: [],
    auditLog: [],
    reportSnapshots: []
  };
  await store.initialize({users:[],teams:[],workspace});
  assert.equal(client.relational.inventory.has('i1'), true);

  store.set('workspace', {...workspace, inventory:[]});
  await store.flush();
  assert.equal(client.relational.inventory.has('i1'), true,
    'a snapshot save must not infer inventory deletion from an absent row');

  const deleted = await store.deleteInventoryItems(['i1']);
  assert.equal(deleted, 1);
  assert.equal(client.relational.inventory.has('i1'), false,
    'an explicit user-requested Remove operation must still delete the selected row');
  await store.close();
});
