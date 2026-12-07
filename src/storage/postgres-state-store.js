'use strict';

const STATE_TABLE = 'threavise_app_state';

function decodePayload(value) {
  if (typeof value !== 'string') return value;
  try {
    return JSON.parse(value);
  } catch {
    return value;
  }
}

function createDisabledStore() {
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
    hasPendingWrites: () => false,
    flush: async () => {},
    getStatus: () => ({ mode: 'json', initialized: false, pendingDocuments: 0, importedKeys: [] }),
    close: async () => {}
  };
}

function createPostgresStateStore(options = {}) {
  const connectionString = String(options.connectionString || process.env.DATABASE_URL || '').trim();
  if (!connectionString) return createDisabledStore();

  const createClient = options.createClient || ((url, clientOptions) => {
    const postgres = require('postgres');
    return postgres(url, clientOptions);
  });

  const sql = createClient(connectionString, {
    max: 2,
    idle_timeout: 20,
    connect_timeout: 10,
    max_lifetime: 60,
    prepare: false,
    // Keep statements sequential on Neon transaction-pooler connections.
    max_pipeline: 1,
    ...(options.clientOptions || {})
  });

  const documents = new Map();
  const pending = new Map();
  let initialized = false;
  let flushing = null;
  let lastError = null;
  let importedKeys = [];
  let lastPersistedAt = null;

  async function initialize(initialDocuments = {}, initOptions = {}) {
    if (initialized) {
      return { documents: Object.fromEntries(documents), importedKeys: [...importedKeys] };
    }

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
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `;
    await sql`CREATE INDEX IF NOT EXISTS threavise_app_sessions_user_id_idx ON threavise_app_sessions (user_id)`;

    const initialEntries = Object.entries(initialDocuments);
    const imported = [];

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
          VALUES (${key}, ${payload}::jsonb, NOW())
          ON CONFLICT (state_key) DO NOTHING
        `;
        documents.set(key, fallbackValue);
        imported.push(key);
      }

      for (const [key, value] of stored) {
        if (!documents.has(key)) documents.set(key, value);
      }
    });

    importedKeys = imported;
    initialized = true;
    lastError = null;
    return { documents: Object.fromEntries(documents), importedKeys: [...importedKeys] };
  }

  async function upsertSession(key, userId, expiresAt) {
    if (!initialized) throw new Error('PostgreSQL state store has not been initialized.');
    const expiry = expiresAt instanceof Date ? expiresAt : new Date(Number(expiresAt));
    if (!Number.isFinite(expiry.getTime())) throw new TypeError('Session expiry is invalid.');
    await sql`
      INSERT INTO threavise_app_sessions (token_hash, user_id, expires_at)
      VALUES (${String(key)}, ${String(userId)}, ${expiry})
      ON CONFLICT (token_hash)
      DO UPDATE SET user_id = EXCLUDED.user_id, expires_at = EXCLUDED.expires_at
    `;
  }

  async function getSession(key) {
    if (!initialized) throw new Error('PostgreSQL state store has not been initialized.');
    const rows = await sql`
      SELECT user_id, expires_at
      FROM threavise_app_sessions
      WHERE token_hash = ${String(key)} AND expires_at > NOW()
      LIMIT 1
    `;
    const row = rows[0];
    if (!row) return null;
    const expiresAt = row.expires_at instanceof Date ? row.expires_at.getTime() : Date.parse(row.expires_at);
    if (!Number.isFinite(expiresAt) || expiresAt <= Date.now()) return null;
    return { userId: String(row.user_id), expiresAt };
  }

  async function deleteSession(key) {
    if (!initialized) throw new Error('PostgreSQL state store has not been initialized.');
    await sql`DELETE FROM threavise_app_sessions WHERE token_hash = ${String(key)}`;
  }

  async function deleteSessionsForUser(userId) {
    if (!initialized) throw new Error('PostgreSQL state store has not been initialized.');
    await sql`DELETE FROM threavise_app_sessions WHERE user_id = ${String(userId)}`;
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
    const payload = JSON.stringify(value);
    if (payload === undefined) throw new TypeError('State document ' + key + ' cannot be serialized.');
    documents.set(key, value);
    pending.set(String(key), payload);
    return true;
  }

  async function flush() {
    if (!initialized || pending.size === 0) return;
    if (flushing) {
      await flushing;
      if (pending.size) return flush();
      return;
    }

    const batch = [...pending.entries()];
    for (const [key] of batch) pending.delete(key);

    flushing = (async () => {
      try {
        await sql.begin(async transaction => {
          for (const [key, payload] of batch) {
            await transaction`
              INSERT INTO threavise_app_state (state_key, payload, updated_at)
              VALUES (${key}, ${payload}::jsonb, NOW())
              ON CONFLICT (state_key)
              DO UPDATE SET payload = EXCLUDED.payload, updated_at = NOW()
            `;
          }
        });
        lastError = null;
        lastPersistedAt = new Date().toISOString();
      } catch (error) {
        for (const [key, payload] of batch) {
          if (!pending.has(key)) pending.set(key, payload);
        }
        lastError = error;
        throw error;
      } finally {
        flushing = null;
      }
    })();

    await flushing;
  }

  function getStatus() {
    return {
      mode: 'postgres',
      initialized,
      pendingDocuments: pending.size,
      importedKeys: [...importedKeys],
      lastPersistedAt,
      lastError: lastError ? String(lastError.message || lastError) : ''
    };
  }

  async function close() {
    try {
      await flush();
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
    hasPendingWrites: () => pending.size > 0 || !!flushing,
    flush,
    getStatus,
    close
  };
}

module.exports = { createPostgresStateStore };
