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
