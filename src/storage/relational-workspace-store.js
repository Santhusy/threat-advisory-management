'use strict';

const { createHash } = require('node:crypto');
const CORE = ['products','inventory','onPremInventory','advisories','results','auditLog','reportSnapshots'];
const arr = value => Array.isArray(value) ? value : [];
const str = value => value === undefined || value === null ? '' : String(value);
const nullable = value => str(value).trim() || null;
const numeric = value => value === '' || value === null || value === undefined || !Number.isFinite(Number(value)) ? null : Number(value);
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
function uniqueBy(rows, keyOf) {
  const unique = new Map();
  for (const row of rows) unique.set(String(keyOf(row)), row);
  return [...unique.values()];
}
function jsonParameter(executor, value) {
  const serialized = JSON.stringify(value);
  if (serialized === undefined) throw new TypeError('Relational database values must be JSON serializable.');
  return typeof executor.json === 'function' ? executor.json(JSON.parse(serialized)) : serialized;
}

function prepareSnapshot(snapshot = {}) {
  const workspace = snapshot.workspace && typeof snapshot.workspace === 'object' ? snapshot.workspace : {};
  const users = uniqueBy(arr(snapshot.users).filter(x => x && str(x.id)), x => x.id);
  const teams = uniqueBy(arr(snapshot.teams).filter(x => x && str(x.id)), x => x.id);
  const products = uniqueBy(arr(workspace.products).filter(x => x && str(x.id)), x => x.id);
  const inventory = [
    ...arr(workspace.inventory).map(x => ({ ...x, scope: x.scope || 'product' })),
    ...arr(workspace.onPremInventory).map(x => ({ ...x, scope: 'onprem' }))
  ].filter(x => x && str(x.id));
  const uniqueInventory = uniqueBy(inventory, x => x.id);
  const advisories = uniqueBy(arr(workspace.advisories).filter(x => x && str(x.id)), x => x.id);
  const results = uniqueBy(arr(workspace.results).filter(x => x && str(x.id)), x => x.id);
  const audit = uniqueBy(arr(workspace.auditLog).filter(x => x && str(x.id)), x => x.id);
  const reports = uniqueBy(arr(workspace.reportSnapshots).filter(x => x && str(x.date)), x => x.date);

  const records = {
    users: users.map((x,i) => ({ id:str(x.id),username:str(x.username),email:str(x.email),role:str(x.role),active:x.active!==false,display_name:str(x.displayName||x.username),created_at:str(x.createdAt),ordinal:i,payload:x })),
    teams: teams.map((x,i) => ({ id:str(x.id),name:str(x.name),description:str(x.description),created_at:str(x.createdAt),ordinal:i,payload:x })),
    memberships: uniqueBy(users.flatMap(x => [...new Set(arr(x.teamIds).filter(Boolean).map(String))].map(teamId => ({ user_id:str(x.id),team_id:teamId,is_spoc:x.isSpoc===true }))), x => x.user_id + '\\u0000' + x.team_id),
    products: products.map((x,i) => ({ id:str(x.id),name:str(x.name),team_id:nullable(x.teamId),spoc_user_id:nullable(x.spocId),status:str(x.status||'Active'),updated_at:str(x.updatedAt||x.createdAt),ordinal:i,payload:x })),
    inventory: uniqueInventory.map((x,i) => ({ id:str(x.id),scope:str(x.scope||'product'),product_id:nullable(x.productId||x.productMasterId),product_name:str(x.product),component:str(x.component),component_normalized:str(x.component).trim().toLowerCase(),version:str(x.version),environment:str(x.environment),team_id:nullable(x.teamId),spoc_user_id:nullable(x.spocId),analysis_status:str(x.analysisStatus),updated_at:str(x.updatedAt),ordinal:i,payload:x })),
    advisories: advisories.map((x,i) => ({ id:str(x.id),advisory_id:str(x.advisoryId||x.id),cve:str(x.cve).toUpperCase(),component:str(x.component),source:str(x.source),severity:str(x.severity),cvss:numeric(x.cvss),epss:numeric(x.epss),published_at:str(x.publishedDate),last_modified_at:str(x.lastModifiedDate),ordinal:i,payload:x })),
    results: results.map((x,i) => ({ id:str(x.id),advisory_id:str(x.advisoryId),cve:str(x.cve||x.advisoryId).toUpperCase(),inventory_item_id:nullable(x.inventoryItemId),product_id:nullable(x.productId),product:str(x.product),component:str(x.component),matched:str(x.matched),team_id:nullable(x.teamId),assigned_to_user_id:nullable(x.assignedTo),verdict:str(x.verdict),status:str(x.status||'Open'),severity:str(x.severity),priority:str(x.priority),cvss:numeric(x.cvss),epss:numeric(x.epss),updated_at:str(x.updatedAt||x.lastSeenAt),ordinal:i,payload:x })),
    auditEvents: audit.map((x,i) => ({ id:str(x.id),result_id:nullable(x.resultId),event:str(x.event),team_id:nullable(x.teamId),changed_by:str(x.changedBy),changed_at:str(x.changedAt),ordinal:i,payload:x })),
    reportSnapshots: reports.map((x,i) => ({ date:str(x.date),captured_at:str(x.capturedAt),ordinal:i,payload:x })),
    meta: Object.fromEntries(Object.entries(workspace).filter(([key]) => !CORE.includes(key)))
  };
  return {
    records,
    fingerprints: Object.fromEntries(Object.entries(records).map(([key,value]) => [key,digest(value)])),
    sourceCounts: {
      users:records.users.length,teams:records.teams.length,products:records.products.length,
      inventory:arr(workspace.inventory).length,onPremInventory:arr(workspace.onPremInventory).length,
      advisories:records.advisories.length,results:records.results.length,
      auditEvents:records.auditEvents.length,reportSnapshots:records.reportSnapshots.length
    }
  };
}

function createRelationalWorkspaceStore() {
  let fingerprints = null;

  async function ensureSchema(tx) {
    await tx`CREATE TABLE IF NOT EXISTS threavise_schema_migrations (migration_key TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), source_counts JSONB NOT NULL DEFAULT '{}'::jsonb)`;
    await tx`CREATE TABLE IF NOT EXISTS threavise_users (id TEXT PRIMARY KEY, username TEXT NOT NULL DEFAULT '', email TEXT NOT NULL DEFAULT '', role TEXT NOT NULL DEFAULT '', active BOOLEAN NOT NULL DEFAULT TRUE, display_name TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT '', sort_order INTEGER NOT NULL DEFAULT 0, payload JSONB NOT NULL)`;
    await tx`CREATE TABLE IF NOT EXISTS threavise_teams (id TEXT PRIMARY KEY, name TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT '', sort_order INTEGER NOT NULL DEFAULT 0, payload JSONB NOT NULL)`;
    await tx`CREATE TABLE IF NOT EXISTS threavise_user_teams (user_id TEXT NOT NULL, team_id TEXT NOT NULL, is_spoc BOOLEAN NOT NULL DEFAULT FALSE, PRIMARY KEY (user_id, team_id))`;
    await tx`CREATE TABLE IF NOT EXISTS threavise_products (id TEXT PRIMARY KEY, name TEXT NOT NULL DEFAULT '', team_id TEXT, spoc_user_id TEXT, status TEXT NOT NULL DEFAULT 'Active', updated_at TEXT NOT NULL DEFAULT '', sort_order INTEGER NOT NULL DEFAULT 0, payload JSONB NOT NULL)`;
    await tx`CREATE TABLE IF NOT EXISTS threavise_inventory_components (id TEXT PRIMARY KEY, scope TEXT NOT NULL DEFAULT 'product', product_id TEXT, product_name TEXT NOT NULL DEFAULT '', component TEXT NOT NULL DEFAULT '', component_normalized TEXT NOT NULL DEFAULT '', version TEXT NOT NULL DEFAULT '', environment TEXT NOT NULL DEFAULT '', team_id TEXT, spoc_user_id TEXT, analysis_status TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT '', sort_order INTEGER NOT NULL DEFAULT 0, payload JSONB NOT NULL)`;
    await tx`CREATE TABLE IF NOT EXISTS threavise_advisories (id TEXT PRIMARY KEY, advisory_id TEXT NOT NULL DEFAULT '', cve TEXT NOT NULL DEFAULT '', component TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL DEFAULT '', cvss NUMERIC, epss NUMERIC, published_at TEXT NOT NULL DEFAULT '', last_modified_at TEXT NOT NULL DEFAULT '', sort_order INTEGER NOT NULL DEFAULT 0, payload JSONB NOT NULL)`;
    await tx`CREATE TABLE IF NOT EXISTS threavise_impact_results (id TEXT PRIMARY KEY, advisory_id TEXT NOT NULL DEFAULT '', cve TEXT NOT NULL DEFAULT '', inventory_item_id TEXT, product_id TEXT, product TEXT NOT NULL DEFAULT '', component TEXT NOT NULL DEFAULT '', matched TEXT NOT NULL DEFAULT '', team_id TEXT, assigned_to_user_id TEXT, verdict TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'Open', severity TEXT NOT NULL DEFAULT '', priority TEXT NOT NULL DEFAULT '', cvss NUMERIC, epss NUMERIC, updated_at TEXT NOT NULL DEFAULT '', sort_order INTEGER NOT NULL DEFAULT 0, payload JSONB NOT NULL)`;
    await tx`CREATE TABLE IF NOT EXISTS threavise_audit_events (id TEXT PRIMARY KEY, result_id TEXT, event TEXT NOT NULL DEFAULT '', team_id TEXT, changed_by TEXT NOT NULL DEFAULT '', changed_at TEXT NOT NULL DEFAULT '', sort_order INTEGER NOT NULL DEFAULT 0, payload JSONB NOT NULL)`;
    await tx`CREATE TABLE IF NOT EXISTS threavise_report_snapshots (date TEXT PRIMARY KEY, captured_at TEXT NOT NULL DEFAULT '', sort_order INTEGER NOT NULL DEFAULT 0, payload JSONB NOT NULL)`;
    await tx`CREATE TABLE IF NOT EXISTS threavise_workspace_meta (meta_key TEXT PRIMARY KEY, payload JSONB NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`;
    await tx`CREATE INDEX IF NOT EXISTS threavise_users_username_idx ON threavise_users (LOWER(username))`;
    await tx`CREATE INDEX IF NOT EXISTS threavise_users_email_idx ON threavise_users (LOWER(email))`;
    await tx`CREATE INDEX IF NOT EXISTS threavise_users_role_active_idx ON threavise_users (role, active)`;
    await tx`CREATE INDEX IF NOT EXISTS threavise_user_teams_team_idx ON threavise_user_teams (team_id, user_id)`;
    await tx`CREATE INDEX IF NOT EXISTS threavise_products_team_idx ON threavise_products (team_id, status)`;
    await tx`CREATE INDEX IF NOT EXISTS threavise_products_name_idx ON threavise_products (LOWER(name))`;
    await tx`CREATE INDEX IF NOT EXISTS threavise_inventory_team_idx ON threavise_inventory_components (team_id, scope)`;
    await tx`CREATE INDEX IF NOT EXISTS threavise_inventory_product_idx ON threavise_inventory_components (product_id, component_normalized)`;
    await tx`CREATE INDEX IF NOT EXISTS threavise_inventory_component_idx ON threavise_inventory_components (component_normalized)`;
    await tx`CREATE INDEX IF NOT EXISTS threavise_advisories_cve_idx ON threavise_advisories (cve)`;
    await tx`CREATE INDEX IF NOT EXISTS threavise_advisories_source_idx ON threavise_advisories (source, published_at)`;
    await tx`CREATE INDEX IF NOT EXISTS threavise_advisories_risk_idx ON threavise_advisories (severity, cvss DESC, epss DESC)`;
    await tx`CREATE INDEX IF NOT EXISTS threavise_results_team_status_idx ON threavise_impact_results (team_id, status)`;
    await tx`CREATE INDEX IF NOT EXISTS threavise_results_cve_idx ON threavise_impact_results (cve)`;
    await tx`CREATE INDEX IF NOT EXISTS threavise_results_inventory_idx ON threavise_impact_results (inventory_item_id)`;
    await tx`CREATE INDEX IF NOT EXISTS threavise_results_risk_idx ON threavise_impact_results (verdict, severity, cvss DESC, epss DESC)`;
    await tx`CREATE INDEX IF NOT EXISTS threavise_results_assignee_idx ON threavise_impact_results (assigned_to_user_id, status)`;
    await tx`CREATE INDEX IF NOT EXISTS threavise_audit_result_changed_idx ON threavise_audit_events (result_id, changed_at DESC)`;
  }

  async function upsertUsers(tx, rows) {
    const json = jsonParameter(tx, rows);
    await tx`
      INSERT INTO threavise_users (id, username, email, role, active, display_name, created_at, sort_order, payload)
      SELECT id, username, email, role, active, display_name, created_at, ordinal, payload
      FROM jsonb_to_recordset(${json}::jsonb) AS x(id TEXT, username TEXT, email TEXT, role TEXT, active BOOLEAN, display_name TEXT, created_at TEXT, ordinal INTEGER, payload JSONB)
      ON CONFLICT (id) DO UPDATE SET username=EXCLUDED.username, email=EXCLUDED.email, role=EXCLUDED.role, active=EXCLUDED.active, display_name=EXCLUDED.display_name, created_at=EXCLUDED.created_at, sort_order=EXCLUDED.sort_order, payload=EXCLUDED.payload
      WHERE threavise_users.payload IS DISTINCT FROM EXCLUDED.payload
    `;
    const ids = rows.map(row => row.id);
    await tx`DELETE FROM threavise_users WHERE id <> ALL(${ids}::text[])`;
  }

  async function upsertTeams(tx, rows) {
    const json = jsonParameter(tx, rows);
    await tx`
      INSERT INTO threavise_teams (id, name, description, created_at, sort_order, payload)
      SELECT id, name, description, created_at, ordinal, payload
      FROM jsonb_to_recordset(${json}::jsonb) AS x(id TEXT, name TEXT, description TEXT, created_at TEXT, ordinal INTEGER, payload JSONB)
      ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name, description=EXCLUDED.description, created_at=EXCLUDED.created_at, sort_order=EXCLUDED.sort_order, payload=EXCLUDED.payload
      WHERE threavise_teams.payload IS DISTINCT FROM EXCLUDED.payload
    `;
    const ids = rows.map(row => row.id);
    await tx`DELETE FROM threavise_teams WHERE id <> ALL(${ids}::text[])`;
  }

  async function upsertMemberships(tx, rows) {
    const json = jsonParameter(tx, rows);
    await tx`
      INSERT INTO threavise_user_teams (user_id, team_id, is_spoc)
      SELECT user_id, team_id, is_spoc
      FROM jsonb_to_recordset(${json}::jsonb) AS x(user_id TEXT, team_id TEXT, is_spoc BOOLEAN)
      ON CONFLICT (user_id, team_id) DO UPDATE SET is_spoc=EXCLUDED.is_spoc
    `;
    await tx`DELETE FROM threavise_user_teams WHERE (user_id, team_id) NOT IN (SELECT user_id, team_id FROM jsonb_to_recordset(${json}::jsonb) AS x(user_id TEXT, team_id TEXT, is_spoc BOOLEAN))`;
  }

  async function upsertProducts(tx, rows) {
    const json = jsonParameter(tx, rows);
    await tx`
      INSERT INTO threavise_products (id, name, team_id, spoc_user_id, status, updated_at, sort_order, payload)
      SELECT id, name, team_id, spoc_user_id, status, updated_at, ordinal, payload
      FROM jsonb_to_recordset(${json}::jsonb) AS x(id TEXT, name TEXT, team_id TEXT, spoc_user_id TEXT, status TEXT, updated_at TEXT, ordinal INTEGER, payload JSONB)
      ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name, team_id=EXCLUDED.team_id, spoc_user_id=EXCLUDED.spoc_user_id, status=EXCLUDED.status, updated_at=EXCLUDED.updated_at, sort_order=EXCLUDED.sort_order, payload=EXCLUDED.payload
      WHERE threavise_products.payload IS DISTINCT FROM EXCLUDED.payload
    `;
    const ids = rows.map(row => row.id);
    await tx`DELETE FROM threavise_products WHERE id <> ALL(${ids}::text[])`;
  }

  async function upsertInventory(tx, rows) {
    const json = jsonParameter(tx, rows);
    await tx`
      INSERT INTO threavise_inventory_components (id, scope, product_id, product_name, component, component_normalized, version, environment, team_id, spoc_user_id, analysis_status, updated_at, sort_order, payload)
      SELECT id, scope, product_id, product_name, component, component_normalized, version, environment, team_id, spoc_user_id, analysis_status, updated_at, ordinal, payload
      FROM jsonb_to_recordset(${json}::jsonb) AS x(id TEXT, scope TEXT, product_id TEXT, product_name TEXT, component TEXT, component_normalized TEXT, version TEXT, environment TEXT, team_id TEXT, spoc_user_id TEXT, analysis_status TEXT, updated_at TEXT, ordinal INTEGER, payload JSONB)
      ON CONFLICT (id) DO UPDATE SET scope=EXCLUDED.scope, product_id=EXCLUDED.product_id, product_name=EXCLUDED.product_name, component=EXCLUDED.component, component_normalized=EXCLUDED.component_normalized, version=EXCLUDED.version, environment=EXCLUDED.environment, team_id=EXCLUDED.team_id, spoc_user_id=EXCLUDED.spoc_user_id, analysis_status=EXCLUDED.analysis_status, updated_at=EXCLUDED.updated_at, sort_order=EXCLUDED.sort_order, payload=EXCLUDED.payload
      WHERE threavise_inventory_components.payload IS DISTINCT FROM EXCLUDED.payload
    `;
    // Inventory is durable workspace data. Snapshot reconciliation may add or
    // update components, but it must never infer deletion from a missing item.
    // Explicit user-initiated removal uses deleteInventoryItems in the state store.
  }

  async function upsertAdvisories(tx, rows) {
    const json = jsonParameter(tx, rows);
    await tx`
      INSERT INTO threavise_advisories (id, advisory_id, cve, component, source, severity, cvss, epss, published_at, last_modified_at, sort_order, payload)
      SELECT id, advisory_id, cve, component, source, severity, cvss, epss, published_at, last_modified_at, ordinal, payload
      FROM jsonb_to_recordset(${json}::jsonb) AS x(id TEXT, advisory_id TEXT, cve TEXT, component TEXT, source TEXT, severity TEXT, cvss NUMERIC, epss NUMERIC, published_at TEXT, last_modified_at TEXT, ordinal INTEGER, payload JSONB)
      ON CONFLICT (id) DO UPDATE SET advisory_id=EXCLUDED.advisory_id, cve=EXCLUDED.cve, component=EXCLUDED.component, source=EXCLUDED.source, severity=EXCLUDED.severity, cvss=EXCLUDED.cvss, epss=EXCLUDED.epss, published_at=EXCLUDED.published_at, last_modified_at=EXCLUDED.last_modified_at, sort_order=EXCLUDED.sort_order, payload=EXCLUDED.payload
      WHERE threavise_advisories.payload IS DISTINCT FROM EXCLUDED.payload
    `;
    const ids = rows.map(row => row.id);
    await tx`DELETE FROM threavise_advisories WHERE id <> ALL(${ids}::text[])`;
  }

  async function upsertResults(tx, rows) {
    const json = jsonParameter(tx, rows);
    await tx`
      INSERT INTO threavise_impact_results (id, advisory_id, cve, inventory_item_id, product_id, product, component, matched, team_id, assigned_to_user_id, verdict, status, severity, priority, cvss, epss, updated_at, sort_order, payload)
      SELECT id, advisory_id, cve, inventory_item_id, product_id, product, component, matched, team_id, assigned_to_user_id, verdict, status, severity, priority, cvss, epss, updated_at, ordinal, payload
      FROM jsonb_to_recordset(${json}::jsonb) AS x(id TEXT, advisory_id TEXT, cve TEXT, inventory_item_id TEXT, product_id TEXT, product TEXT, component TEXT, matched TEXT, team_id TEXT, assigned_to_user_id TEXT, verdict TEXT, status TEXT, severity TEXT, priority TEXT, cvss NUMERIC, epss NUMERIC, updated_at TEXT, ordinal INTEGER, payload JSONB)
      ON CONFLICT (id) DO UPDATE SET advisory_id=EXCLUDED.advisory_id, cve=EXCLUDED.cve, inventory_item_id=EXCLUDED.inventory_item_id, product_id=EXCLUDED.product_id, product=EXCLUDED.product, component=EXCLUDED.component, matched=EXCLUDED.matched, team_id=EXCLUDED.team_id, assigned_to_user_id=EXCLUDED.assigned_to_user_id, verdict=EXCLUDED.verdict, status=EXCLUDED.status, severity=EXCLUDED.severity, priority=EXCLUDED.priority, cvss=EXCLUDED.cvss, epss=EXCLUDED.epss, updated_at=EXCLUDED.updated_at, sort_order=EXCLUDED.sort_order, payload=EXCLUDED.payload
      WHERE threavise_impact_results.payload IS DISTINCT FROM EXCLUDED.payload
    `;
    const ids = rows.map(row => row.id);
    await tx`DELETE FROM threavise_impact_results WHERE id <> ALL(${ids}::text[])`;
  }

  async function upsertAuditEvents(tx, rows) {
    const json = jsonParameter(tx, rows);
    await tx`
      INSERT INTO threavise_audit_events (id, result_id, event, team_id, changed_by, changed_at, sort_order, payload)
      SELECT id, result_id, event, team_id, changed_by, changed_at, ordinal, payload
      FROM jsonb_to_recordset(${json}::jsonb) AS x(id TEXT, result_id TEXT, event TEXT, team_id TEXT, changed_by TEXT, changed_at TEXT, ordinal INTEGER, payload JSONB)
      ON CONFLICT (id) DO UPDATE SET result_id=EXCLUDED.result_id, event=EXCLUDED.event, team_id=EXCLUDED.team_id, changed_by=EXCLUDED.changed_by, changed_at=EXCLUDED.changed_at, sort_order=EXCLUDED.sort_order, payload=EXCLUDED.payload
      WHERE threavise_audit_events.payload IS DISTINCT FROM EXCLUDED.payload
    `;
    const ids = rows.map(row => row.id);
    await tx`DELETE FROM threavise_audit_events WHERE id <> ALL(${ids}::text[])`;
  }

  async function upsertReportSnapshots(tx, rows) {
    const json = jsonParameter(tx, rows);
    await tx`
      INSERT INTO threavise_report_snapshots (date, captured_at, sort_order, payload)
      SELECT date, captured_at, ordinal, payload
      FROM jsonb_to_recordset(${json}::jsonb) AS x(date TEXT, captured_at TEXT, ordinal INTEGER, payload JSONB)
      ON CONFLICT (date) DO UPDATE SET captured_at=EXCLUDED.captured_at, sort_order=EXCLUDED.sort_order, payload=EXCLUDED.payload
      WHERE threavise_report_snapshots.payload IS DISTINCT FROM EXCLUDED.payload
    `;
    const dates = rows.map(row => row.date);
    await tx`DELETE FROM threavise_report_snapshots WHERE date <> ALL(${dates}::text[])`;
  }

  async function syncSnapshot(tx, prepared, changed = null) {
    const rows = prepared.records;
    const should = key => !changed || changed.includes(key);
    if (should('teams')) await upsertTeams(tx, rows.teams);
    if (should('users')) await upsertUsers(tx, rows.users);
    if (should('memberships')) await upsertMemberships(tx, rows.memberships);
    if (should('products')) await upsertProducts(tx, rows.products);
    if (should('inventory')) await upsertInventory(tx, rows.inventory);
    if (should('advisories')) await upsertAdvisories(tx, rows.advisories);
    if (should('results')) await upsertResults(tx, rows.results);
    if (should('auditEvents')) await upsertAuditEvents(tx, rows.auditEvents);
    if (should('reportSnapshots')) await upsertReportSnapshots(tx, rows.reportSnapshots);
    if (should('meta')) {
      const meta = jsonParameter(tx, rows.meta);
      await tx`
        INSERT INTO threavise_workspace_meta (meta_key, payload, updated_at)
        VALUES ('workspace', ${meta}::jsonb, NOW())
        ON CONFLICT (meta_key) DO UPDATE SET payload=EXCLUDED.payload, updated_at=NOW()
        WHERE threavise_workspace_meta.payload IS DISTINCT FROM EXCLUDED.payload
      `;
    }
  }

  async function loadSnapshot(tx) {
    const [users, teams, products, inventory, advisories, results, auditEvents, reportSnapshots, metaRows] = await Promise.all([
      tx`SELECT payload FROM threavise_users ORDER BY sort_order, id`,
      tx`SELECT payload FROM threavise_teams ORDER BY sort_order, id`,
      tx`SELECT payload FROM threavise_products ORDER BY sort_order, id`,
      tx`SELECT scope, payload FROM threavise_inventory_components ORDER BY sort_order, id`,
      tx`SELECT payload FROM threavise_advisories ORDER BY sort_order, id`,
      tx`SELECT payload FROM threavise_impact_results ORDER BY sort_order, id`,
      tx`SELECT payload FROM threavise_audit_events ORDER BY sort_order, id`,
      tx`SELECT payload FROM threavise_report_snapshots ORDER BY sort_order, date`,
      tx`SELECT payload FROM threavise_workspace_meta WHERE meta_key='workspace' LIMIT 1`
    ]);
    const inventoryRows = inventory.filter(row => String(row.scope || 'product') === 'product').map(row => row.payload);
    const onPremRows = inventory.filter(row => String(row.scope || 'product') === 'onprem').map(row => row.payload);
    return {
      users: users.map(row => row.payload),
      teams: teams.map(row => row.payload),
      workspace: {
        ...(metaRows[0]?.payload || {}),
        products: products.map(row => row.payload),
        inventory: inventoryRows,
        onPremInventory: onPremRows,
        advisories: advisories.map(row => row.payload),
        results: results.map(row => row.payload),
        auditLog: auditEvents.map(row => row.payload),
        reportSnapshots: reportSnapshots.map(row => row.payload)
      }
    };
  }

  async function listProducts(executor, options = {}) {
    const includeAll = options.includeAll === true;
    const teamIds = Array.isArray(options.teamIds) ? options.teamIds.map(String) : [];
    const rows = await executor`
      SELECT p.payload, COUNT(i.id)::integer AS inventory_count
      FROM threavise_products p
      LEFT JOIN threavise_inventory_components i
        ON i.scope = 'product'
       AND (i.product_id = p.id OR (i.product_id IS NULL AND LOWER(i.product_name) = LOWER(p.name)))
      WHERE ${includeAll} OR p.team_id = ANY(${teamIds}::text[])
      GROUP BY p.id, p.payload, p.sort_order
      ORDER BY p.sort_order, p.id
    `;
    return {
      products: rows.map(row => row.payload),
      inventoryCounts: Object.fromEntries(rows.map(row => [String(row.payload.id), Number(row.inventory_count) || 0]))
    };
  }

  async function getWorkspaceUpdatedAt(executor) {
    const rows = await executor`
      SELECT COALESCE(payload->>'updatedAt', updated_at::text) AS updated_at
      FROM threavise_workspace_meta
      WHERE meta_key = 'workspace'
      LIMIT 1
    `;
    return String(rows[0]?.updated_at || '');
  }

  async function getInventoryAnalysisStatus(executor, options = {}) {
    const ids = Array.isArray(options.ids) ? [...new Set(options.ids.map(String).filter(Boolean))] : [];
    const includeAll = options.includeAll === true;
    const teamIds = Array.isArray(options.teamIds) ? options.teamIds.map(String) : [];
    const allIds = ids.length === 0;
    const inventoryRows = await executor`
      SELECT scope, payload
      FROM threavise_inventory_components
      WHERE (${includeAll} OR team_id = ANY(${teamIds}::text[]))
        AND (${allIds} OR id = ANY(${ids}::text[]))
      ORDER BY sort_order, id
    `;
    const visibleIds = inventoryRows
      .map(row => String(row.payload?.id || ''))
      .filter(Boolean);
    if (!visibleIds.length) return { items: [], results: [] };

    const resultRows = await executor`
      SELECT payload
      FROM threavise_impact_results
      WHERE inventory_item_id = ANY(${visibleIds}::text[])
        AND (${includeAll} OR team_id = ANY(${teamIds}::text[]))
      ORDER BY sort_order DESC, id
    `;
    return {
      items: inventoryRows.map(row => ({
        ...row.payload,
        scope: String(row.scope || row.payload?.scope || 'product')
      })),
      results: resultRows.map(row => row.payload)
    };
  }

  async function listInventory(executor, options = {}) {
    const includeAll = options.includeAll === true;
    const teamIds = Array.isArray(options.teamIds) ? options.teamIds.map(String) : [];
    const teamId = String(options.teamId || '');
    const productId = String(options.productId || '');
    const search = String(options.search || '').trim().toLowerCase();
    const page = Math.max(1, Number(options.page) || 1);
    const pageSize = Math.min(200, Math.max(1, Number(options.pageSize) || 50));
    const offset = (page - 1) * pageSize;
    const where = `
      (${includeAll} OR team_id = ANY(${teamIds}::text[]))
      AND scope = 'product'
      AND (${teamId} = '' OR team_id = ${teamId})
      AND (${productId} = '' OR product_id = ${productId})
      AND (${search} = '' OR component_normalized LIKE '%' || ${search} || '%' OR LOWER(product_name) LIKE '%' || ${search} || '%')
    `;
    const countRows = await executor`
      SELECT COUNT(*)::integer AS total
      FROM threavise_inventory_components
      WHERE (${includeAll} OR team_id = ANY(${teamIds}::text[]))
        AND scope = 'product'
        AND (${teamId} = '' OR team_id = ${teamId})
        AND (${productId} = '' OR product_id = ${productId})
        AND (${search} = '' OR component_normalized LIKE '%' || ${search} || '%' OR LOWER(product_name) LIKE '%' || ${search} || '%')
    `;
    const rows = await executor`
      SELECT payload
      FROM threavise_inventory_components
      WHERE (${includeAll} OR team_id = ANY(${teamIds}::text[]))
        AND scope = 'product'
      AND (${teamId} = '' OR team_id = ${teamId})
      AND (${productId} = '' OR product_id = ${productId})
      AND (${search} = '' OR component_normalized LIKE '%' || ${search} || '%' OR LOWER(product_name) LIKE '%' || ${search} || '%')
      ORDER BY sort_order, id
      LIMIT ${pageSize} OFFSET ${offset}
    `;
    return { items: rows.map(row => row.payload), total: Number(countRows[0]?.total) || 0, page, pageSize };
  }

  async function listImpactResults(executor, options = {}) {
    const includeAll = options.includeAll === true;
    const teamIds = Array.isArray(options.teamIds) ? options.teamIds.map(String) : [];
    const teamId = String(options.teamId || '');
    const verdict = String(options.verdict || '');
    const status = String(options.status || '');
    const search = String(options.search || '').trim().toLowerCase();
    const page = Math.max(1, Number(options.page) || 1);
    const pageSize = Math.min(200, Math.max(1, Number(options.pageSize) || 50));
    const sort = ['epss','cvss','updated_at','status'].includes(String(options.sort || '')) ? String(options.sort) : 'updated_at';
    const direction = String(options.direction || '').toLowerCase() === 'asc' ? 'asc' : 'desc';

    // Fetch all rows in the caller's authorized team scope before grouping.
    // Filtering and pagination happen after grouping so a component cannot be
    // split across pages and a CVE search still returns its complete group.
    const rows = await executor`
      SELECT payload
      FROM threavise_impact_results
      WHERE (${includeAll} OR team_id = ANY(${teamIds}::text[]))
        AND (${teamId} = '' OR team_id = ${teamId})
      ORDER BY updated_at DESC, sort_order DESC, id
    `;
    const records = rows.map(row => row.payload).filter(Boolean);
    const normalize = value => String(value || '').trim().toLowerCase().replace(/\s+/g, ' ');
    const groups = new Map();
    for (const record of records) {
      const team = String(record.teamId || '');
      const product = normalize(record.product);
      const component = normalize(record.component);
      const fallback = String(record.inventoryItemId || record.inventoryId || record.id || '');
      const identity = product && component ? team + '|product:' + product + '|component:' + component
        : team + '|fallback:' + fallback;
      if (!groups.has(identity)) groups.set(identity, []);
      groups.get(identity).push(record);
    }
    let grouped = [...groups.entries()].map(([key, findings]) => {
      findings.sort((a,b) => new Date(b.updatedAt || 0).getTime() - new Date(a.updatedAt || 0).getTime());
      const representative = findings[0];
      const cves = [...new Set(findings.map(row => String(row.cve || row.advisoryId || '').trim()).filter(Boolean))].sort();
      const statuses = [...new Set(findings.map(row => String(row.status || 'Open')))];
      const verdicts = [...new Set(findings.map(row => String(row.verdict || 'Unknown')))];
      return {
        ...representative,
        id: representative.id,
        groupKey: key,
        cves,
        findings,
        findingCount: findings.length,
        status: statuses.length === 1 ? statuses[0] : 'Multiple',
        verdict: verdicts.length === 1 ? verdicts[0] : 'Multiple'
      };
    });
    if (verdict) grouped = grouped.filter(group => group.findings.some(row => String(row.verdict || '') === verdict));
    if (status) grouped = grouped.filter(group => group.findings.some(row => String(row.status || 'Open') === status));
    if (search) grouped = grouped.filter(group => group.findings.some(row =>
      [row.cve,row.advisoryId,row.component,row.product,row.matched].join(' ').toLowerCase().includes(search)
    ));
    const metric = (group, field) => {
      const values = group.findings.map(row => Number(row[field])).filter(Number.isFinite);
      if (!values.length) return null;
      return direction === 'asc' ? Math.min(...values) : Math.max(...values);
    };
    grouped.sort((a,b) => {
      let comparison = 0;
      if (sort === 'epss' || sort === 'cvss') {
        const left = metric(a, sort), right = metric(b, sort);
        comparison = (left ?? (direction === 'asc' ? Infinity : -Infinity)) - (right ?? (direction === 'asc' ? Infinity : -Infinity));
      } else if (sort === 'status') {
        const normalizeStatus = value => ['Patched','Validation Pending'].includes(String(value || '')) ? 'Patch Applied' : String(value || 'Open');
        comparison = normalizeStatus(a.status).localeCompare(normalizeStatus(b.status), undefined, {sensitivity:'base'});
      } else {
        comparison = new Date(a.updatedAt || 0).getTime() - new Date(b.updatedAt || 0).getTime();
      }
      return direction === 'asc' ? comparison : -comparison;
    });
    const total = grouped.length;
    const offset = (page - 1) * pageSize;
    return { items: grouped.slice(offset, offset + pageSize), total, page, pageSize };
  }

  async function initialize(tx, legacySnapshot) {
    await ensureSchema(tx);
    const migrations = await tx`
      SELECT migration_key FROM threavise_schema_migrations
      WHERE migration_key='001-relational-workspace'
      LIMIT 1
    `;
    if (!migrations.length) {
      const prepared = prepareSnapshot(legacySnapshot);
      await syncSnapshot(tx, prepared);
      await tx`
        INSERT INTO threavise_schema_migrations (migration_key, source_counts)
        VALUES ('001-relational-workspace', ${jsonParameter(tx, prepared.sourceCounts)}::jsonb)
        ON CONFLICT (migration_key) DO NOTHING
      `;
      fingerprints = prepared.fingerprints;
    }
    const loaded = await loadSnapshot(tx);
    fingerprints = prepareSnapshot(loaded).fingerprints;
    return loaded;
  }

  function prepareForWrite(snapshot) {
    return prepareSnapshot(snapshot);
  }

  async function writePrepared(tx, prepared, changed) {
    await syncSnapshot(tx, prepared, changed);
  }

  function markCommitted(prepared) {
    fingerprints = prepared.fingerprints;
  }

  function changedCollections(prepared) {
    if (!fingerprints) return Object.keys(prepared.fingerprints);
    return Object.keys(prepared.fingerprints).filter(key => fingerprints[key] !== prepared.fingerprints[key]);
  }

  function getStatus() {
    return { mode:'postgres-relational', migrated:!!fingerprints, collections:fingerprints ? Object.keys(fingerprints) : [] };
  }

  return { initialize, prepareForWrite, writePrepared, markCommitted, changedCollections, listProducts, listInventory, getWorkspaceUpdatedAt, getInventoryAnalysisStatus, listImpactResults, getStatus };
}

module.exports = { createRelationalWorkspaceStore, prepareSnapshot };
