'use strict';

const STATE_TABLE = 'threavise_app_state';
const { createRelationalWorkspaceStore } = require('./relational-workspace-store');

function jsonParameter(executor, serialized, label = 'Database value') {
  if (serialized === undefined) throw new TypeError(label + ' cannot be serialized.');
  const value = JSON.parse(serialized);
  return typeof executor.json === 'function' ? executor.json(value) : serialized;
}

function decodePayload(value) {
  if (typeof value !== 'string') return value;
  try {
    return JSON.parse(value);
  } catch {
    return value;
  }
}

function createDisabledStore() {
  const jobs = new Map();
  const snapshot = job => job ? { ...job } : null;
  async function enqueueImpactJobs(items = []) {
    const queued = [];
    for (const item of items) {
      const key = String(item.jobKey || '');
      if (!key) continue;
      let job = [...jobs.values()].find(row => row.jobKey === key);
      if (!job) {
        job = { ...item, status: 'Pending', attempts: 0, maxAttempts: Number(item.maxAttempts) || 4,
          availableAt: Date.now(), lockedBy: '', lockedAt: 0, lastError: '', createdAt: new Date().toISOString() };
        jobs.set(job.jobId, job);
      }
      queued.push(snapshot(job));
    }
    return queued;
  }
  async function claimImpactJob(workerId, leaseMs = 600000) {
    const now = Date.now();
    for (const job of jobs.values()) {
      if (job.status === 'Processing' && Number(job.lockedAt) + leaseMs < now) {
        if (job.attempts >= job.maxAttempts) {
          job.status = 'Failed';
          job.lastError = job.lastError || 'Worker lease expired after maximum attempts.';
        } else job.status = 'Pending';
        job.lockedBy = '';
        job.lockedAt = 0;
      }
    }
    const job = [...jobs.values()].filter(row => row.status === 'Pending' && Number(row.availableAt) <= now)
      .sort((a,b) => Number(a.availableAt)-Number(b.availableAt) || String(a.createdAt).localeCompare(String(b.createdAt)))[0];
    if (!job) return null;
    job.status = 'Processing'; job.attempts += 1; job.lockedBy = String(workerId); job.lockedAt = now;
    return snapshot(job);
  }

  async function completeImpactJob(jobId, workerId) {
    const job = jobs.get(String(jobId));
    if (!job || job.status !== 'Processing' || job.lockedBy !== String(workerId)) return false;
    Object.assign(job, { status: 'Completed', lockedBy: '', lockedAt: 0, completedAt: new Date().toISOString(), lastError: '' });
    return true;
  }
  async function failImpactJob(jobId, workerId, error) {
    const job = jobs.get(String(jobId));
    if (!job || job.status !== 'Processing' || job.lockedBy !== String(workerId)) return null;
    const retry = job.attempts < job.maxAttempts;
    Object.assign(job, { status: retry ? 'Pending' : 'Failed', lockedBy: '', lockedAt: 0,
      availableAt: Date.now() + (retry ? Math.min(900000, 1000 * (2 ** job.attempts)) : 0),
      lastError: String(error && error.message || error || 'Impact analysis failed.').slice(0, 1000) });
    return snapshot(job);
  }
  async function heartbeatImpactJob(jobId, workerId) {
    const job = jobs.get(String(jobId));
    if (!job || job.status !== 'Processing' || job.lockedBy !== String(workerId)) return false;
    job.lockedAt = Date.now();
    return true;
  }
  async function getNextImpactJobDelay(leaseMs = 600000) {
    const now = Date.now();
    const due = [...jobs.values()].flatMap(job => {
      if (job.attempts >= job.maxAttempts) return [];
      if (job.status === 'Pending') return [Number(job.availableAt) || now];
      if (job.status === 'Processing') return [Number(job.lockedAt) + Math.max(1000, Number(leaseMs) || 600000)];
      return [];
    });
    return due.length ? Math.max(0, Math.min(...due) - now) : null;
  }
  return {
    enabled: false,
    initialize: async initialDocuments => ({ documents: { ...initialDocuments }, importedKeys: [] }),
    isInitialized: () => false,
    has: () => false,
    get: (_key, fallback) => fallback,
    bind: (_key, value) => value,
    set: () => false,
    upsertSession: async () => {},
    getSession: async () => null,
    deleteSession: async () => {},
    deleteSessionsForUser: async () => {},
    persistDocumentAndEnqueueImpactJobs: async (_key, _value, items) => enqueueImpactJobs(items),
    enqueueImpactJobs,
    claimImpactJob,
    completeImpactJob,
    failImpactJob,
    heartbeatImpactJob,
    getNextImpactJobDelay,
    hasPendingWrites: () => false,
    flush: async () => {},
    getStatus: () => ({ mode: 'json', initialized: false, pendingDocuments: 0, importedKeys: [], impactJobs: [...jobs.values()].map(snapshot) }),
    close: async () => {}
  };
}

function createPostgresStateStore(options = {}) {
  const connectionString = String(options.connectionString || process.env.DATABASE_URL || '').trim();
  if (!connectionString) return createDisabledStore();

  const createClient = options.createClient || ((url, clientOptions) => {
    // postgres@4 is ESM-only. Node.js 20.19+ exposes its default export to
    // CommonJS require(); keep the factory compatible with injected test clients.
    const postgresModule = require('postgres');
    const postgres = postgresModule.default || postgresModule;
    if (typeof postgres !== 'function') {
      throw new TypeError('The postgres package did not expose a usable client factory.');
    }
    return postgres(url, clientOptions);
  });

  const sql = createClient(connectionString, {
    max: 2,
    idle_timeout: 20,
    connect_timeout: 10,
    max_lifetime: 60,
    prepare: false,
    // Keep statements sequential on pooled PostgreSQL connections.
    max_pipeline: 1,
    ...(options.clientOptions || {})
  });

  const relationalWorkspaceStore = createRelationalWorkspaceStore();

  let reconnectCount = 0;
  let closing = false;
  let activeOperations = 0;
  let activeOperationWaiters = [];
  let lastSuccessfulQueryAt = null;
  let lastQueryDurationMs = null;

  function connectionTarget() {
    try {
      const url = new URL(connectionString);
      return {
        host: url.hostname,
        database: decodeURIComponent(url.pathname.replace(/^\//, '')) || 'postgres',
        role: decodeURIComponent(url.username || ''),
        pooled: url.hostname.toLowerCase().includes('pooler')
      };
    } catch {
      return { host: '', database: '', role: '', pooled: false };
    }
  }

  function isTransientConnectionError(error) {
    const code = String(error?.code || error?.cause?.code || '').toUpperCase();
    const transientCodes = new Set([
      '57P01', '57P02', '57P03',
      '08000', '08001', '08003', '08006',
      'ECONNRESET', 'ECONNREFUSED', 'ECONNABORTED',
      'ETIMEDOUT', 'EPIPE', 'EHOSTUNREACH', 'ENETUNREACH',
      'ERR_SOCKET_CLOSED', 'CONNECTION_CLOSED', 'CONNECT_TIMEOUT'
    ]);
    // postgres.js can surface a dropped/closed socket from its queued writer
    // as this TypeError rather than a Node socket error code.
    if (/Cannot read properties of null \(reading ['"]write['"]\)/i.test(String(error?.message || ''))) return true;
    if (transientCodes.has(code)) return true;
    const message = String(error?.message || error?.cause?.message || '').toLowerCase();
    return /terminating connection due to administrator command|server closed the connection unexpectedly|connection terminated unexpectedly|connection (?:is )?closed|socket hang up|econnreset|econnrefused|etimedout|epipe|could(?: not|n't) connect to compute node|connection timeout/.test(message);
  }

  const delay = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));

  // Postgres.js reconnects on the next query after a socket is dropped, but
  // the query already in flight is rejected. Retry only idempotent operations.
  async function withConnectionRetry(operation, action, allowClosing = false) {
    if (closing && !allowClosing) throw new Error('PostgreSQL client is shutting down; new database operations are not accepted.');
    activeOperations += 1;
    try {
      let attempt = 0;
      const retryDelays = [500, 1500, 3000];
      while (true) {
        const startedAt = Date.now();
        try {
          const result = await action();
          lastSuccessfulQueryAt = new Date().toISOString();
          lastQueryDurationMs = Date.now() - startedAt;
          lastError = null;
          return result;
        } catch (error) {
          lastError = error;
          if (attempt >= retryDelays.length || !isTransientConnectionError(error)) {
            throw error;
          }
          // PostgreSQL may terminate every client when a backend process crashes
          // (57P02). Give the compute a short recovery window, then retry the
          // idempotent query/transaction. Pending flush snapshots are restored
          // by flush() if all retries fail, so a later flush can safely resume.
          reconnectCount += 1;
          await delay(retryDelays[attempt]);
          attempt += 1;
        }
      }
    } finally {
      activeOperations -= 1;
      if (activeOperations === 0) {
        for (const resolve of activeOperationWaiters.splice(0)) resolve();
      }
    }
  }

  function waitForActiveOperations() {
    if (activeOperations === 0) return Promise.resolve();
    return new Promise(resolve => activeOperationWaiters.push(resolve));
  }

  const documents = new Map();
  const pending = new Map();
  let relationalPending = false;
  let initialized = false;
  let flushing = null;
  let lastError = null;
  let importedKeys = [];
  let lastPersistedAt = null;

  async function initialize(initialDocuments = {}, initOptions = {}) {
    if (initialized) {
      return { documents: Object.fromEntries(documents), importedKeys: [...importedKeys] };
    }

    const initialEntries = Object.entries(initialDocuments);
    const imported = await withConnectionRetry('initialize', async () => {
      documents.clear();
      await sql`SELECT 1 AS connected`;
      await sql`
        CREATE TABLE IF NOT EXISTS threavise_app_state (
          state_key TEXT PRIMARY KEY,
          payload JSONB NOT NULL,
          updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
      `;
      await sql`
        CREATE TABLE IF NOT EXISTS threavise_app_sessions (
          token_hash TEXT PRIMARY KEY,
          user_id TEXT NOT NULL,
          expires_at TIMESTAMPTZ NOT NULL,
          last_activity_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
      `;
      await sql`ALTER TABLE threavise_app_sessions ADD COLUMN IF NOT EXISTS last_activity_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`;
      await sql`CREATE INDEX IF NOT EXISTS threavise_app_sessions_user_id_idx ON threavise_app_sessions (user_id)`;
      await sql`
        CREATE TABLE IF NOT EXISTS threavise_impact_jobs (
          job_id TEXT PRIMARY KEY,
          job_key TEXT NOT NULL UNIQUE,
          component_id TEXT NOT NULL,
          inventory_revision TEXT NOT NULL,
          product TEXT NOT NULL DEFAULT '',
          component TEXT NOT NULL DEFAULT '',
          scope TEXT NOT NULL DEFAULT 'product',
          source TEXT NOT NULL DEFAULT 'inventory',
          status TEXT NOT NULL DEFAULT 'Pending',
          attempts INTEGER NOT NULL DEFAULT 0,
          max_attempts INTEGER NOT NULL DEFAULT 4,
          available_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
          locked_by TEXT NOT NULL DEFAULT '',
          locked_at TIMESTAMPTZ,
          last_error TEXT NOT NULL DEFAULT '',
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
          updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
          completed_at TIMESTAMPTZ
        )
      `;
      await sql`CREATE INDEX IF NOT EXISTS threavise_impact_jobs_ready_idx ON threavise_impact_jobs (status, available_at, created_at)`;
      await sql`CREATE INDEX IF NOT EXISTS threavise_impact_jobs_component_idx ON threavise_impact_jobs (component_id, created_at DESC)`;

      const importedThisAttempt = [];
      await sql.begin(async transaction => {
        const rows = await transaction`SELECT state_key, payload FROM threavise_app_state`;
        const stored = new Map(rows.map(row => [String(row.state_key), decodePayload(row.payload)]));
        const requiredSourceKeys = Array.isArray(initOptions.requiredSourceKeys) ? initOptions.requiredSourceKeys : [];
        const availableSourceKeys = new Set(Array.isArray(initOptions.availableSourceKeys) ? initOptions.availableSourceKeys : []);
        const allowEmpty = initOptions.allowEmpty === true;
        const missingSourceKeys = requiredSourceKeys.filter(key => !stored.has(key) && !availableSourceKeys.has(key));
        if (missingSourceKeys.length && !allowEmpty) {
          throw new Error('PostgreSQL has no existing workspace state and the local JSON source is missing (' + missingSourceKeys.join(', ') + '). Restore the persistent DATA_DIR backup or explicitly allow a new empty database with ALLOW_EMPTY_POSTGRES_INITIALIZATION=true.');
        }

        for (const [key, fallbackValue] of initialEntries) {
          if (stored.has(key)) {
            documents.set(key, stored.get(key));
            continue;
          }
          const payload = JSON.stringify(fallbackValue);
          if (payload === undefined) throw new TypeError('State document ' + key + ' cannot be serialized.');
          await transaction`
            INSERT INTO threavise_app_state (state_key, payload, updated_at)
            VALUES (${key}, ${jsonParameter(transaction, payload, 'State document ' + key)}::jsonb, NOW())
            ON CONFLICT (state_key) DO NOTHING
          `;
          documents.set(key, fallbackValue);
          importedThisAttempt.push(key);
        }
        for (const [key, value] of stored) {
          if (!documents.has(key)) documents.set(key, value);
        }

        // Migrate the legacy workspace JSONB document once. From this point,
        // relational tables become the source of truth for core collections.
        const relational = await relationalWorkspaceStore.initialize(transaction, {
          workspace: documents.get('workspace') || initialDocuments.workspace || {},
          users: documents.get('users') || initialDocuments.users || [],
          teams: documents.get('teams') || initialDocuments.teams || []
        });
        documents.set('workspace', relational.workspace);
        documents.set('users', relational.users);
        documents.set('teams', relational.teams);
        // Keep the legacy JSON state documents as mirrors of the normalized source of truth.
        // Older deployments and operational diagnostics may still inspect these keys.
        for (const [key, value] of [['workspace', relational.workspace], ['users', relational.users], ['teams', relational.teams]]) {
          const payload = JSON.stringify(value);
          if (payload === undefined) throw new TypeError('State document ' + key + ' cannot be serialized.');
          await transaction`
            INSERT INTO threavise_app_state (state_key, payload, updated_at)
            VALUES (${key}, ${jsonParameter(transaction, payload, 'State document ' + key)}::jsonb, NOW())
            ON CONFLICT (state_key) DO UPDATE SET payload = EXCLUDED.payload, updated_at = NOW()
          `;
        }
      });
      return importedThisAttempt;
    });

    importedKeys = imported;
    initialized = true;
    lastError = null;
    return { documents: Object.fromEntries(documents), importedKeys: [...importedKeys] };
  }


  function mapImpactJob(row) {
    if (!row) return null;
    return {
      jobId: String(row.job_id), jobKey: String(row.job_key), componentId: String(row.component_id),
      inventoryRevision: String(row.inventory_revision), product: String(row.product || ''),
      component: String(row.component || ''), scope: String(row.scope || 'product'),
      source: String(row.source || 'inventory'), status: String(row.status || 'Pending'),
      attempts: Number(row.attempts) || 0, maxAttempts: Number(row.max_attempts) || 4,
      lastError: String(row.last_error || ''), lockedBy: String(row.locked_by || ''),
      createdAt: row.created_at instanceof Date ? row.created_at.toISOString() : String(row.created_at || '')
    };
  }

  async function insertImpactJobs(transaction, items = []) {
    for (const item of items) {
      if (!item || !item.jobId || !item.jobKey || !item.componentId || !item.inventoryRevision) continue;
      await transaction`
        INSERT INTO threavise_impact_jobs
          (job_id, job_key, component_id, inventory_revision, product, component, scope, source, max_attempts)
        VALUES
          (${String(item.jobId)}, ${String(item.jobKey)}, ${String(item.componentId)},
           ${String(item.inventoryRevision)}, ${String(item.product || '')},
           ${String(item.component || '')}, ${String(item.scope || 'product')},
           ${String(item.source || 'inventory')}, ${Math.max(1, Number(item.maxAttempts) || 4)})
        ON CONFLICT (job_key) DO NOTHING
      `;
    }
  }

  async function enqueueImpactJobs(items = []) {
    if (!initialized) throw new Error('PostgreSQL state store has not been initialized.');
    if (!Array.isArray(items) || !items.length) return [];
    await withConnectionRetry('enqueue-impact-jobs', () => sql.begin(transaction => insertImpactJobs(transaction, items)));
    return items.map(item => ({ ...item, status: 'Pending' }));
  }

  async function persistDocumentAndEnqueueImpactJobs(key, value, items = []) {
    if (!initialized) throw new Error('PostgreSQL state store has not been initialized.');
    const stateKey = String(key);
    if (stateKey === 'workspace') {
      const snapshot = {
        workspace: value,
        users: documents.get('users') || [],
        teams: documents.get('teams') || []
      };
      const prepared = relationalWorkspaceStore.prepareForWrite(snapshot);
      const changed = relationalWorkspaceStore.changedCollections(prepared);
      await withConnectionRetry('persist-relational-workspace-and-impact-jobs', () => sql.begin(async transaction => {
        if (changed.length) await relationalWorkspaceStore.writePrepared(transaction, prepared, changed);
        const mirrorPayload = JSON.stringify(value);
        if (mirrorPayload === undefined) throw new TypeError('State document workspace cannot be serialized.');
        await transaction`
          INSERT INTO threavise_app_state (state_key, payload, updated_at)
          VALUES ('workspace', ${jsonParameter(transaction, mirrorPayload, 'State document workspace')}::jsonb, NOW())
          ON CONFLICT (state_key) DO UPDATE SET payload = EXCLUDED.payload, updated_at = NOW()
        `;
        await insertImpactJobs(transaction, items);
      }));
      relationalWorkspaceStore.markCommitted(prepared);
      documents.set('workspace', value);
      relationalPending = false;
    } else {
      const payload = JSON.stringify(value);
      if (payload === undefined) throw new TypeError('State document ' + stateKey + ' cannot be serialized.');
      await withConnectionRetry('persist-document-and-impact-jobs', () => sql.begin(async transaction => {
        await transaction`
          INSERT INTO threavise_app_state (state_key, payload, updated_at)
          VALUES (${stateKey}, ${jsonParameter(transaction, payload, 'State document ' + stateKey)}::jsonb, NOW())
          ON CONFLICT (state_key)
          DO UPDATE SET payload = EXCLUDED.payload, updated_at = NOW()
        `;
        await insertImpactJobs(transaction, items);
      }));
      documents.set(stateKey, value);
      pending.delete(stateKey);
    }
    lastError = null;
    lastPersistedAt = new Date().toISOString();
    return items.map(item => ({ ...item, status: 'Pending' }));
  }

  async function claimImpactJob(workerId, leaseMs = 600000) {
    if (!initialized) throw new Error('PostgreSQL state store has not been initialized.');
    const worker = String(workerId || '');
    if (!worker) throw new TypeError('Impact worker ID is required.');
    return withConnectionRetry('claim-impact-job', async () => {
      // Recover a claim whose response was lost when the database connection
      // dropped. This prevents a retry from leasing a second job to one worker.
      const existing = await sql`
        SELECT * FROM threavise_impact_jobs
        WHERE status = 'Processing' AND locked_by = ${worker}
        ORDER BY locked_at DESC
        LIMIT 1
      `;
      if (existing[0]) return mapImpactJob(existing[0]);

      const expiredBefore = new Date(Date.now() - Math.max(1000, Number(leaseMs) || 600000));
      await sql`
        UPDATE threavise_impact_jobs
        SET status = 'Failed', locked_by = '', locked_at = NULL, updated_at = NOW(),
            last_error = CASE WHEN last_error = '' THEN 'Worker lease expired after maximum attempts.' ELSE last_error END
        WHERE status = 'Processing' AND locked_at < ${expiredBefore} AND attempts >= max_attempts
      `;
      const rows = await sql`
        WITH candidate AS (
          SELECT job_id
          FROM threavise_impact_jobs
          WHERE attempts < max_attempts
            AND ((status = 'Pending' AND available_at <= NOW())
              OR (status = 'Processing' AND locked_at < ${expiredBefore}))
          ORDER BY available_at ASC, created_at ASC
          FOR UPDATE SKIP LOCKED
          LIMIT 1
        )
        UPDATE threavise_impact_jobs AS job
        SET status = 'Processing', attempts = job.attempts + 1,
            locked_by = ${worker}, locked_at = NOW(), updated_at = NOW()
        FROM candidate
        WHERE job.job_id = candidate.job_id
        RETURNING job.*
      `;
      return mapImpactJob(rows[0]);
    });
  }

  async function getNextImpactJobDelay(leaseMs = 600000) {
    if (!initialized) throw new Error('PostgreSQL state store has not been initialized.');
    const lease = Math.max(1000, Number(leaseMs) || 600000);
    const rows = await withConnectionRetry('next-impact-job-delay', () => sql`
      SELECT MIN(due_at) AS next_at
      FROM (
        SELECT available_at AS due_at
        FROM threavise_impact_jobs
        WHERE status = 'Pending' AND attempts < max_attempts
        UNION ALL
        SELECT locked_at + (${lease} * INTERVAL '1 millisecond') AS due_at
        FROM threavise_impact_jobs
        WHERE status = 'Processing' AND attempts < max_attempts AND locked_at IS NOT NULL
      ) AS scheduled_jobs
    `);
    const nextAt = rows[0]?.next_at;
    if (!nextAt) return null;
    const timestamp = nextAt instanceof Date ? nextAt.getTime() : Date.parse(nextAt);
    return Number.isFinite(timestamp) ? Math.max(0, timestamp - Date.now()) : null;
  }

  async function completeImpactJob(jobId, workerId) {
    if (!initialized) throw new Error('PostgreSQL state store has not been initialized.');
    const rows = await withConnectionRetry('complete-impact-job', () => sql`
      UPDATE threavise_impact_jobs
      SET status = 'Completed', locked_by = '', locked_at = NULL,
          last_error = '', completed_at = NOW(), updated_at = NOW()
      WHERE job_id = ${String(jobId)} AND status = 'Processing' AND locked_by = ${String(workerId)}
      RETURNING job_id
    `);
    return rows.length > 0;
  }

  async function failImpactJob(jobId, workerId, error) {
    if (!initialized) throw new Error('PostgreSQL state store has not been initialized.');
    const retryAt = new Date(Date.now() + 60000);
    const rows = await withConnectionRetry('fail-impact-job', () => sql`
      UPDATE threavise_impact_jobs
      SET status = CASE WHEN attempts < max_attempts THEN 'Pending' ELSE 'Failed' END,
          available_at = CASE WHEN attempts < max_attempts THEN ${retryAt} ELSE available_at END,
          locked_by = '', locked_at = NULL, updated_at = NOW(),
          last_error = ${String(error && error.message || error || 'Impact analysis failed.').slice(0, 1000)}
      WHERE job_id = ${String(jobId)} AND status = 'Processing' AND locked_by = ${String(workerId)}
      RETURNING *
    `);
    return mapImpactJob(rows[0]);
  }

  async function heartbeatImpactJob(jobId, workerId) {
    if (!initialized) throw new Error('PostgreSQL state store has not been initialized.');
    const rows = await withConnectionRetry('heartbeat-impact-job', () => sql`
      UPDATE threavise_impact_jobs
      SET locked_at = NOW(), updated_at = NOW()
      WHERE job_id = ${String(jobId)} AND status = 'Processing' AND locked_by = ${String(workerId)}
      RETURNING job_id
    `);
    return rows.length > 0;
  }

  async function upsertSession(key, userId, expiresAt, lastActivityAt = Date.now()) {
    if (!initialized) throw new Error('PostgreSQL state store has not been initialized.');
    const expiry = expiresAt instanceof Date ? expiresAt : new Date(Number(expiresAt));
    const activity = lastActivityAt instanceof Date ? lastActivityAt : new Date(Number(lastActivityAt));
    if (!Number.isFinite(expiry.getTime())) throw new TypeError('Session expiry is invalid.');
    if (!Number.isFinite(activity.getTime())) throw new TypeError('Session activity timestamp is invalid.');
    await withConnectionRetry('upsert-session', () => sql`
      INSERT INTO threavise_app_sessions (token_hash, user_id, expires_at, last_activity_at)
      VALUES (${String(key)}, ${String(userId)}, ${expiry}, ${activity})
      ON CONFLICT (token_hash)
      DO UPDATE SET user_id = EXCLUDED.user_id, expires_at = EXCLUDED.expires_at, last_activity_at = EXCLUDED.last_activity_at
    `);
  }

  async function getSession(key) {
    if (!initialized) throw new Error('PostgreSQL state store has not been initialized.');
    const rows = await withConnectionRetry('get-session', () => sql`
      SELECT user_id, expires_at, last_activity_at
      FROM threavise_app_sessions
      WHERE token_hash = ${String(key)} AND expires_at > NOW()
      LIMIT 1
    `);
    const row = rows[0];
    if (!row) return null;
    const expiresAt = row.expires_at instanceof Date ? row.expires_at.getTime() : Date.parse(row.expires_at);
    const lastActivityAt = row.last_activity_at instanceof Date ? row.last_activity_at.getTime() : Date.parse(row.last_activity_at);
    if (!Number.isFinite(expiresAt) || expiresAt <= Date.now()) return null;
    return { userId: String(row.user_id), expiresAt, lastActivityAt };
  }

  async function deleteSession(key) {
    if (!initialized) throw new Error('PostgreSQL state store has not been initialized.');
    await withConnectionRetry('delete-session', () => sql`DELETE FROM threavise_app_sessions WHERE token_hash = ${String(key)}`);
  }

  async function deleteSessionsForUser(userId) {
    if (!initialized) throw new Error('PostgreSQL state store has not been initialized.');
    await withConnectionRetry('delete-user-sessions', () => sql`DELETE FROM threavise_app_sessions WHERE user_id = ${String(userId)}`);
  }

  function has(key) {
    return documents.has(key);
  }

  function get(key, fallback) {
    return documents.has(key) ? documents.get(key) : fallback;
  }

  function bind(key, value) {
    if (!initialized) throw new Error('PostgreSQL state store has not been initialized.');
    documents.set(String(key), value);
    return value;
  }

  function set(key, value) {
    if (!initialized) throw new Error('PostgreSQL state store has not been initialized.');
    const stateKey = String(key);
    if (['workspace', 'users', 'teams'].includes(stateKey)) {
      const payload = JSON.stringify(value);
      if (payload === undefined) throw new TypeError('State document ' + stateKey + ' cannot be serialized.');
      documents.set(stateKey, value);
      pending.set(stateKey, payload);
      relationalPending = true;
      return true;
    }
    const payload = JSON.stringify(value);
    if (payload === undefined) throw new TypeError('State document ' + stateKey + ' cannot be serialized.');
    documents.set(stateKey, value);
    pending.set(stateKey, payload);
    return true;
  }

  async function flush(options = {}) {
    if (closing && options.allowClosing !== true) throw new Error('PostgreSQL client is shutting down; flush is unavailable.');
    if (!initialized || (pending.size === 0 && !relationalPending)) return;
    if (flushing) {
      await flushing;
      if (pending.size || relationalPending) return flush();
      return;
    }

    const batch = [...pending.entries()];
    for (const [key] of batch) pending.delete(key);
    const hasRelationalBatch = relationalPending;
    const relationalSnapshot = hasRelationalBatch ? {
      workspace: documents.get('workspace') || {},
      users: documents.get('users') || [],
      teams: documents.get('teams') || []
    } : null;
    if (hasRelationalBatch) relationalPending = false;

    flushing = (async () => {
      let prepared = null;
      try {
        await withConnectionRetry('flush-storage', () => sql.begin(async transaction => {
          if (relationalSnapshot) {
            prepared = relationalWorkspaceStore.prepareForWrite(relationalSnapshot);
            const changed = relationalWorkspaceStore.changedCollections(prepared);
            if (changed.length) await relationalWorkspaceStore.writePrepared(transaction, prepared, changed);
          }
          for (const [key, payload] of batch) {
            await transaction`
              INSERT INTO threavise_app_state (state_key, payload, updated_at)
              VALUES (${key}, ${jsonParameter(transaction, payload, 'State document ' + key)}::jsonb, NOW())
              ON CONFLICT (state_key)
              DO UPDATE SET payload = EXCLUDED.payload, updated_at = NOW()
            `;
          }
        }), options.allowClosing === true);
        if (prepared) relationalWorkspaceStore.markCommitted(prepared);
        lastError = null;
        lastPersistedAt = new Date().toISOString();
      } catch (error) {
        for (const [key, payload] of batch) {
          if (!pending.has(key)) pending.set(key, payload);
        }
        if (hasRelationalBatch) relationalPending = true;
        lastError = error;
        throw error;
      } finally {
        flushing = null;
      }
    })();

    await flushing;
    if (pending.size || relationalPending) return flush();
  }

  async function listProducts(options = {}) {
    if (!initialized) throw new Error('PostgreSQL state store has not been initialized.');
    return withConnectionRetry('list-relational-products', () => relationalWorkspaceStore.listProducts(sql, options));
  }

  async function listInventory(options = {}) {
    if (!initialized) throw new Error('PostgreSQL state store has not been initialized.');
    return withConnectionRetry('list-relational-inventory', () => relationalWorkspaceStore.listInventory(sql, options));
  }

  async function getInventoryAnalysisStatus(options = {}) {
    if (!initialized) throw new Error('PostgreSQL state store has not been initialized.');
    return withConnectionRetry('inventory-analysis-status', () =>
      relationalWorkspaceStore.getInventoryAnalysisStatus(sql, options)
    );
  }

  async function getWorkspaceUpdatedAt() {
    if (!initialized) throw new Error('PostgreSQL state store has not been initialized.');
    return withConnectionRetry('workspace-revision', () => relationalWorkspaceStore.getWorkspaceUpdatedAt(sql));
  }

  async function deleteInventoryItems(ids = []) {
    if (!initialized) throw new Error('PostgreSQL state store has not been initialized.');
    const uniqueIds = [...new Set((Array.isArray(ids) ? ids : [ids]).map(String).filter(Boolean))];
    if (!uniqueIds.length) return 0;
    const rows = await withConnectionRetry('explicit-inventory-removal', () => sql`DELETE FROM threavise_inventory_components WHERE id = ANY(${uniqueIds}::text[]) RETURNING id`);
    return rows.length;
  }

  async function listImpactResults(options = {}) {
    if (!initialized) throw new Error('PostgreSQL state store has not been initialized.');
    return withConnectionRetry('list-relational-impact-results', () => relationalWorkspaceStore.listImpactResults(sql, options));
  }

  async function checkHealth(options = {}) {
    if (!initialized) throw new Error('PostgreSQL state store has not been initialized.');
    const timeoutMs = Math.max(1000, Math.min(15000, Number(options.timeoutMs) || 8000));
    const probeSql = createClient(connectionString, {
      ...(options.clientOptions || {}),
      max: 1,
      idle_timeout: 1,
      connect_timeout: Math.min(5, Math.ceil(timeoutMs / 1000)),
      max_lifetime: 15,
      prepare: false,
      max_pipeline: 1
    });
    const startedAt = Date.now();
    let timeoutHandle;
    try {
      const rows = await Promise.race([
        probeSql`
          SELECT
            NOW()::text AS database_time,
            current_database() AS database_name,
            current_user AS database_role,
            pg_postmaster_start_time()::text AS compute_started_at,
            current_setting('max_connections')::integer AS max_connections,
            pg_is_in_recovery() AS is_replica,
            (SELECT count(*)::integer FROM pg_stat_activity WHERE datname = current_database()) AS connection_count
        `,
        new Promise((_, reject) => {
          timeoutHandle = setTimeout(() => reject(Object.assign(
            new Error('The PostgreSQL health query timed out after ' + Math.ceil(timeoutMs / 1000) + ' seconds.'),
            { code: 'HEALTH_CHECK_TIMEOUT' }
          )), timeoutMs);
        })
      ]);
      lastSuccessfulQueryAt = new Date().toISOString();
      lastQueryDurationMs = Date.now() - startedAt;
      lastError = null;
      return {
        connected: true,
        mode: 'postgres',
        target: connectionTarget(),
        server: rows[0] || {},
        lastSuccessfulQueryAt,
        lastQueryDurationMs,
        reconnectCount
      };
    } catch (error) {
      lastError = error;
      throw error;
    } finally {
      if (timeoutHandle) clearTimeout(timeoutHandle);
      // This probe owns a one-connection pool. Closing it cannot cancel an
      // unrelated application query, and its end timeout bounds a dead socket.
      if (typeof probeSql.end === 'function') {
        try { await probeSql.end({ timeout: 1 }); } catch {}
      }
    }
  }


  function getStatus() {
    return {
      mode: 'postgres',
      initialized,
      pendingDocuments: pending.size,
      relationalPending,
      relational: relationalWorkspaceStore.getStatus(),
      importedKeys: [...importedKeys],
      lastPersistedAt,
      lastError: lastError ? String(lastError.message || lastError) : '',
      lastSuccessfulQueryAt,
      lastQueryDurationMs,
      reconnectCount,
      target: connectionTarget()
    };
  }


  async function close() {
    if (closing) return;
    // Stop accepting new queries first, then drain in-flight work. Flush the
    // final queued snapshot while the client is still available, and only
    // close the pool after every operation has settled.
    closing = true;
    try {
      await waitForActiveOperations();
      await flush({ allowClosing: true });
      await waitForActiveOperations();
    } finally {
      if (typeof sql.end === 'function') await sql.end({ timeout: 5 });
    }
  }

  return {
    enabled: true,
    initialize,
    isInitialized: () => initialized,
    has,
    get,
    bind,
    set,
    upsertSession,
    getSession,
    deleteSession,
    deleteSessionsForUser,
    persistDocumentAndEnqueueImpactJobs,
    enqueueImpactJobs,
    claimImpactJob,
    completeImpactJob,
    failImpactJob,
    heartbeatImpactJob,
    getNextImpactJobDelay,
    hasPendingWrites: () => pending.size > 0 || relationalPending || !!flushing,
    flush,
    getStatus,
    checkHealth,
    listProducts,
    listInventory,
    getInventoryAnalysisStatus,
    getWorkspaceUpdatedAt,
    deleteInventoryItems,
    listImpactResults,
    close
  };
}

module.exports = { createPostgresStateStore };
