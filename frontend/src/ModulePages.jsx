import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "./api.js";

const ELEVATED = ["admin", "superadmin"];
const EDIT_ROLES = ["admin", "superadmin", "analyst"];
const RESULT_STATUSES = ["Open", "Acknowledged", "In Progress", "Patch Applied", "Not Affected", "Accepted risk", "False positive", "N/A"];

function elevated(user) {
  return ELEVATED.includes(String(user?.role || "").toLowerCase());
}
function canEdit(user) {
  return EDIT_ROLES.includes(String(user?.role || "").toLowerCase());
}
function componentFindingKey(row) {
  const inventoryId = String(row?.inventoryItemId || row?.inventoryId || row?.inventoryComponentId || "").trim();
  if (inventoryId) return "inventory:" + inventoryId;
  const productId = String(row?.productId || row?.productMasterId || row?.product || "").trim().toLowerCase();
  const component = String(row?.component || row?.componentName || "").trim().toLowerCase();
  const team = String(row?.teamId || "").trim();
  const deployment = String(row?.deployment || row?.scope || "").trim().toLowerCase();
  if (productId || component || team || deployment) return "component:" + [productId, component, team, deployment].join("|");
  // Incomplete API rows must not collapse into one artificial component.
  return "finding:" + String(row?.id || row?.cve || row?.advisoryId || Math.random());
}

function summarizeComponentRemediation(rows) {
  const terminal = new Set(["verified patched", "not affected", "accepted risk", "false positive", "n/a", "closed"]);
  const pending = new Set(["open", "acknowledged", "in progress", "patch applied", "validation pending"]);
  const counts = {};
  let actionRequiredCount = 0;
  let actionableCount = 0;
  const activeActionableVerdicts = new Set();
  for (const row of rows || []) {
    const status = String(row.status || "Open").trim() || "Open";
    const statusKey = status.toLowerCase();
    counts[status] = (counts[status] || 0) + 1;
    const actionable = ["IMPACTED", "LIKELY IMPACTED", "VERIFY MATCH"].includes(String(row.verdict || "").toUpperCase());
    if (actionable) actionableCount += 1;
    if (pending.has(statusKey) || (actionable && !terminal.has(statusKey))) {
      actionRequiredCount += 1;
      if (actionable) activeActionableVerdicts.add(String(row.verdict || '').toUpperCase());
    }
  }
  const labels = ["Open", "Acknowledged", "In Progress", "Patch Applied", "Validation Pending", "Verified Patched", "Not Affected", "Accepted risk", "False positive", "N/A"];
  const summaryText = labels.filter(label => counts[label]).map(label => counts[label] + " " + label)
    .concat(Object.keys(counts).filter(label => !labels.includes(label)).map(label => counts[label] + " " + label)).join(" · ");
  const statuses = Object.keys(counts);
  const status = actionRequiredCount ? "Action Required" : statuses.length === 1 ? statuses[0] : statuses.length ? "Mixed" : "Unknown";
  const verdictOrder = ["IMPACTED", "LIKELY IMPACTED", "VERIFY MATCH"];
  const verdict = verdictOrder.find(value => activeActionableVerdicts.has(value)) || verdictOrder.find(value =>
    (rows || []).some(row => String(row.verdict || "").toUpperCase() === value)
  ) || String(rows?.[0]?.verdict || "Unknown");
  return { status, summaryText, statusCounts: counts, cveCount: (rows || []).length, actionRequiredCount, actionableCount, verdict };
}

function groupFindingsByComponent(rows) {
  const safeRows = Array.isArray(rows) ? rows.filter(row => row && typeof row === "object" && !Array.isArray(row)) : [];
  const groups = new Map();
  for (const row of safeRows) {
    const key = componentFindingKey(row);
    const group = groups.get(key) || { key, rows: [] };
    group.rows.push(row);
    groups.set(key, group);
  }
  return [...groups.values()].map(group => {
    const ordered = [...group.rows].sort((a, b) => {
      const aDate = Date.parse(a.identifiedAt || a.publishedDate || a.reportedDate || "") || 0;
      const bDate = Date.parse(b.identifiedAt || b.publishedDate || b.reportedDate || "") || 0;
      return bDate - aDate || (Date.parse(b.identifiedAt || b.updatedAt || "") || 0) - (Date.parse(a.identifiedAt || a.updatedAt || "") || 0);
    });
    const latestUpdated = [...ordered].sort((a, b) =>
      (Date.parse(b.remediationUpdatedAt || b.updatedAt || b.identifiedAt || "") || 0) -
      (Date.parse(a.remediationUpdatedAt || a.updatedAt || a.identifiedAt || "") || 0)
    )[0] || ordered[0];
    const primaryCritical = ordered.find(row => row.isPrimaryCriticalAssignment === true);
    const primaryRemediation = ordered.find(row => row.isPrimaryRemediationAssignment === true);
    const remediationSummary = ordered.find(row => row.componentRemediationSummary)?.componentRemediationSummary || summarizeComponentRemediation(ordered);
    return { ...group, rows: ordered, latest: primaryRemediation || ordered[0], primaryCritical, primaryRemediation, latestUpdated, cveCount: remediationSummary.cveCount || ordered.length, remediationSummary };
  }).sort((a, b) => (Date.parse(b.latest?.publishedDate || b.latest?.reportedDate || "") || 0) - (Date.parse(a.latest?.publishedDate || a.latest?.reportedDate || "") || 0));
}

function dateLabel(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
}
function dateInput(value) {
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  return date.getFullYear() + "-" + String(date.getMonth() + 1).padStart(2, "0") + "-" + String(date.getDate()).padStart(2, "0");
}
function shortError(error) {
  return error?.message || "The request could not be completed.";
}
function queryString(values) {
  const params = new URLSearchParams();
  Object.entries(values).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== "") params.set(key, String(value));
  });
  return params.toString();
}

function PageHeading({ eyebrow, title, description, actions }) {
  return (
    <div className="page-heading module-heading">
      <div><span className="eyebrow">{eyebrow || "WORKSPACE"}</span><h1>{title}</h1>{description && <p>{description}</p>}</div>
      {actions && <div className="heading-actions">{actions}</div>}
    </div>
  );
}
function ModuleError({ error, retry }) {
  if (!error) return null;
  return <div className="error-banner" role="alert"><span>{error}</span>{retry && <button type="button" onClick={retry}>Retry</button>}</div>;
}
function ModuleLoading({ label = "Loading records…" }) {
  return <div className="module-loading"><span className="loader" /><span>{label}</span></div>;
}
function EmptyRows({ children = "No records found." }) {
  return <div className="module-empty">{children}</div>;
}
function Card({ title, description, actions, children }) {
  return <section className="content-card module-card"><div className="card-heading"><div><h2>{title}</h2>{description && <p>{description}</p>}</div>{actions}</div>{children}</section>;
}
function DataTable({ columns, rows, empty = "No records found.", rowKey = "id" }) {
  if (!rows?.length) return <EmptyRows>{empty}</EmptyRows>;
  return (
    <div className="table-scroll">
      <table><thead><tr>{columns.map(column => <th key={column.key}>{column.label}</th>)}</tr></thead>
        <tbody>{rows.map((row, index) => <tr key={row[rowKey] || index}>{columns.map(column => <td key={column.key}>{column.render ? column.render(row) : row[column.key] ?? "—"}</td>)}</tr>)}</tbody>
      </table>
    </div>
  );
}
function StatusTag({ value }) {
  const text = String(value || "Unknown");
  const safe = text.toLowerCase().replace(/[^a-z0-9]+/g, "-");
  return <span className={"status-pill " + safe}>{text}</span>;
}
function Field({ label, children, wide = false }) {
  return <label className={"module-field" + (wide ? " field-wide" : "")}><span>{label}</span>{children}</label>;
}
function FormActions({ busy, onCancel, saveLabel = "Save" }) {
  return <div className="module-form-actions"><button type="button" className="secondary-button" onClick={onCancel} disabled={busy}>Cancel</button><button type="submit" className="primary-button" disabled={busy}>{busy ? "Saving…" : saveLabel}</button></div>;
}

export default function ModulePage({ pageId, user }) {
  const admin = elevated(user);
  const superAdmin = String(user?.role || "").toLowerCase() === "superadmin";
  switch (pageId) {
    case "products": return <ProductManagementPage user={user} />;
    case "inventory": return <ProductManagementPage user={user} initialTab="inventory" />;
    case "feeds": return admin ? <ThreatIntelligencePage user={user} section="feeds" /> : <EmptyRows>Administrator access is required for Threat Intelligence.</EmptyRows>;
    case "sources": return admin ? <ThreatIntelligencePage user={user} section="sources" /> : <EmptyRows>Administrator access is required for Source Catalog.</EmptyRows>;
    case "priority": return admin ? <ThreatIntelligencePage user={user} section="priority" /> : <EmptyRows>Administrator access is required for Risk Prioritization.</EmptyRows>;
    case "news": return <ThreatIntelligenceNewsPage />;
    case "results": return <ImpactResultsPage user={user} />;
    case "critical-advisories": return elevated(user) || user?.criticalAdvisoryTeamAccess === true ? <CriticalAdvisoryPage user={user} /> : <EmptyRows>Critical Advisory Management is not enabled for your team.</EmptyRows>;
    case "remediation": return <RemediationPage user={user} section="remediation" />;
    case "notifications": return admin ? <RemediationPage user={user} section="notifications" /> : <EmptyRows>Administrator access is required for Notifications &amp; Reminders.</EmptyRows>;
    case "teams": return admin ? <AdministrationPage user={user} initialTab="teams" /> : <EmptyRows>Administrator access is required for Team Management.</EmptyRows>;
    case "users": return admin ? <AdministrationPage user={user} initialTab="users" /> : <EmptyRows>Administrator access is required for User Management.</EmptyRows>;
    case "configurations": return superAdmin ? <AdministrationPage user={user} initialTab="settings" /> : <EmptyRows>Super Admin access is required for Configurations.</EmptyRows>;
    case "advisory-cleanup": return superAdmin ? <HistoricalAdvisoryCleanupPage /> : <EmptyRows>Super Admin access is required for Historical Advisory Cleanup.</EmptyRows>;
    case "reports": return <ReportsPage user={user} />;
    case "system-health": return admin ? <SystemHealthPage /> : <EmptyRows>Administrator access is required for System Health.</EmptyRows>;
    default: return <EmptyRows>This module is not available.</EmptyRows>;
  }
}


function SystemHealthPage() {
  const [health, setHealth] = useState(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");

  const load = useCallback(async (quiet = false) => {
    if (quiet) setRefreshing(true); else setLoading(true);
    setError("");
    try { setHealth(await api("/api/admin/system-health")); }
    catch (requestError) { setError(shortError(requestError)); }
    finally { setLoading(false); setRefreshing(false); }
  }, []);

  useEffect(() => {
    let active = true;
    let inFlight = false;
    const refresh = async () => {
      if (!active || inFlight || document.visibilityState !== "visible") return;
      inFlight = true;
      try {
        const result = await api("/api/admin/system-health");
        if (active) { setHealth(result); setError(""); }
      } catch (requestError) {
        if (active) setError(shortError(requestError));
      } finally { inFlight = false; if (active) setLoading(false); }
    };
    void refresh();
    const timer = window.setInterval(refresh, 30000);
    const onVisibility = () => { if (document.visibilityState === "visible") void refresh(); };
    document.addEventListener("visibilitychange", onVisibility);
    return () => { active = false; window.clearInterval(timer); document.removeEventListener("visibilitychange", onVisibility); };
  }, []);

  const status = value => value === true || value === "healthy" ? "Healthy" : value === false || value === "unhealthy" ? "Attention required" : value || "Unknown";
  const checks = health ? [
    { name: "Application process", value: status(health.application?.status), detail: health.application?.uptimeSeconds != null ? "Uptime " + Math.floor(health.application.uptimeSeconds / 60) + " minutes" : "Process status" },
    { name: "Database", value: status(health.database?.connected), detail: health.database?.lastQueryDurationMs != null ? "Last query " + health.database.lastQueryDurationMs + " ms" : health.database?.error || health.database?.mode || "Database connection" },
    { name: "Persistence queue", value: health.database?.pendingWrites ? "Pending writes" : "No pending writes", detail: health.database?.lastPersistedAt ? "Last persisted " + dateLabel(health.database.lastPersistedAt) : "Persistence timestamp unavailable" },
    { name: "Feed scheduler", value: status(health.feeds?.schedulerEnabled), detail: "Last feed run " + dateLabel(health.feeds?.lastRun) },
    { name: "Impact scan", value: health.impactScan?.status || "Unknown", detail: health.impactScan?.lastError || "Last completed " + dateLabel(health.impactScan?.lastCompletedAt) },
    { name: "Inventory worker", value: health.inventoryWorker?.active ? "Processing" : "Idle", detail: health.inventoryWorker?.activeJobId ? "Active job " + health.inventoryWorker.activeJobId : "No active job" }
  ] : [];

  return <section className="legacy-module-page">
    <PageHeading eyebrow="PLATFORM OPERATIONS" title="System Health" description="Operational status for the application, database, feeds and background processing."
      actions={<button className="primary-button" type="button" onClick={() => load(true)} disabled={refreshing}>{refreshing ? "Refreshing…" : "Refresh now"}</button>} />
    <ModuleError error={error} retry={() => load(false)} />
    {loading && !health ? <ModuleLoading label="Checking platform health…" /> : <>
      {health && <div className="legacy-kpi-grid">
        <article className="legacy-kpi-card"><label>Application version</label><strong>{health.application?.version || "Not set"}</strong></article>
        <article className="legacy-kpi-card"><label>Commit</label><strong title={health.application?.commit || ""}>{health.application?.commit?.slice(0, 8) || "Not set"}</strong></article>
        <article className="legacy-kpi-card"><label>Feed sources</label><strong>{Number(health.feeds?.sourceCount || 0).toLocaleString()}</strong></article>
        <article className="legacy-kpi-card"><label>Feed refresh</label><strong>{health.feeds?.running ? "Running" : health.feeds?.lastRun ? "Completed" : "Not run"}</strong></article>
        <article className="legacy-kpi-card"><label>Database reconnects</label><strong>{Number(health.database?.reconnectCount || 0).toLocaleString()}</strong></article>
        <article className="legacy-kpi-card"><label>Pending DB writes</label><strong>{Number(health.database?.pendingDocuments || 0).toLocaleString()}</strong></article>
        <article className="legacy-kpi-card"><label>EPSS sync</label><strong>{health.feeds?.epss?.status || "Not run"}</strong></article>
      </div>}
      <Card title="Service checks" description="Automatically refreshed every 30 seconds while this page is visible.">
        {checks.length ? <DataTable columns={[
          { key: "name", label: "Service" },
          { key: "value", label: "Status", render: row => <StatusTag value={row.value} /> },
          { key: "detail", label: "Details" }
        ]} rows={checks} rowKey="name" /> : <EmptyRows>Health information is not available.</EmptyRows>}
      </Card>
      <Card title="Feed activity" description="Latest recorded feed refresh activity.">
        <DataTable columns={[
          { key: "source", label: "Source" }, { key: "time", label: "Last run", render: row => dateLabel(row.time) },
          { key: "added", label: "Added" }, { key: "updated", label: "Updated" }, { key: "removed", label: "Removed" }
        ]} rows={health?.feeds?.history || []} empty="No feed history is available." />
      </Card>
      <Card title="Recent operational errors" description="Errors currently exposed by existing scheduler and persistence status.">
        {health?.errors?.length ? <DataTable columns={[
          { key: "area", label: "Area" }, { key: "message", label: "Error" }, { key: "time", label: "Recorded" }
        ]} rows={health.errors} /> : <EmptyRows>No recent errors are currently reported by the monitored services.</EmptyRows>}
      </Card>
      <p className="module-muted">Last deployment: {dateLabel(health?.application?.deployedAt)}. Deployment metadata is shown only when the hosting environment supplies it. Health checks are diagnostic and do not modify application data.</p>
    </>}
  </section>;
}

function ProductManagementPage({ user, initialTab }) {
  const admin = elevated(user);
  const [tab, setTab] = useState(initialTab || (admin ? "products" : "inventory"));
  useEffect(() => {
    setTab(initialTab || (admin ? "products" : "inventory"));
  }, [initialTab, admin]);
  return (
    <section className="legacy-module-page">
      <div className="module-tabs legacy-module-tabs" role="tablist" aria-label="Product Management modules">
        {admin && <button type="button" role="tab" aria-selected={tab === "products"} className={tab === "products" ? "active" : ""} onClick={() => setTab("products")}>Products</button>}
        <button type="button" role="tab" aria-selected={tab === "inventory"} className={tab === "inventory" ? "active" : ""} onClick={() => setTab("inventory")}>Product Inventory</button>
      </div>
      {tab === "products" && admin ? <ProductsPage user={user} /> : <InventoryPage user={user} />}
    </section>
  );
}

function ProductsPage({ user }) {
  const [data, setData] = useState({ products: [], teams: [], users: [], inventoryCounts: {} });
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [editing, setEditing] = useState(null);
  const [form, setForm] = useState({ name: "", teamId: "", spocId: "", status: "Active" });
  const isAdmin = elevated(user);
  const loadRequestSequence = useRef(0);

  const load = useCallback(async () => {
    const requestId = ++loadRequestSequence.current;
    setLoading(true); setError("");
    try {
      const result = await api("/api/products");
      if (requestId === loadRequestSequence.current) setData(result);
    } catch (requestError) {
      if (requestId === loadRequestSequence.current) setError(shortError(requestError));
    } finally {
      if (requestId === loadRequestSequence.current) setLoading(false);
    }
  }, []);
  useEffect(() => {
    void load();
    return () => { loadRequestSequence.current += 1; };
  }, [load]);

  function startEdit(product = null) {
    setEditing(product?.id || "new");
    setForm(product ? {
      name: product.name || "", teamId: product.teamId || "", spocId: product.spocId || "",
      status: product.status || "Active"
    } : { name: "", teamId: "", spocId: "", status: "Active" });
    setNotice("");
  }
  async function save(event) {
    event.preventDefault();
    if (!form.name.trim() || !form.teamId || !form.spocId) {
      setError("Product name, owning team and product SPOC are required."); return;
    }
    setBusy(true); setError("");
    try {
      const body = { ...form, name: form.name.trim() };
      await api(editing === "new" ? "/api/products" : "/api/products/" + editing, {
        method: editing === "new" ? "POST" : "PUT", body
      });
      setEditing(null); setNotice("Product saved. Its inventory and impact ownership remain linked."); await load();
    } catch (requestError) { setError(shortError(requestError)); }
    finally { setBusy(false); }
  }
  async function remove(product) {
    if (!window.confirm("Delete " + product.name + "? Products with linked inventory cannot be deleted.")) return;
    setError("");
    try { await api("/api/products/" + product.id, { method: "DELETE" }); setNotice("Product removed."); await load(); }
    catch (requestError) { setError(shortError(requestError)); }
  }

  const eligibleUsers = data.users.filter(item => item.active !== false && (item.teamIds || []).includes(form.teamId));
  return (
    <section>
      <PageHeading eyebrow="INVENTORY OWNERSHIP" title="Product Management" description="Maintain product ownership, teams, SPOCs and lifecycle status."
        actions={<button className="primary-button" type="button" onClick={() => startEdit()} disabled={!isAdmin}>+ Add product</button>} />
      <ModuleError error={error} retry={load} />
      {notice && <div className="success-notice">{notice}<button type="button" onClick={() => setNotice("")}>Dismiss</button></div>}
      {editing && (
        <Card title={editing === "new" ? "Create product" : "Edit product"} description="The selected SPOC must be an active member of the owning team.">
          <form className="module-form" onSubmit={save}>
            <Field label="Product name"><input value={form.name} onChange={e => setForm({ ...form, name: e.target.value })} required /></Field>
            <Field label="Owning team"><select value={form.teamId} onChange={e => setForm({ ...form, teamId: e.target.value, spocId: "" })} required><option value="">Select team</option>{data.teams.map(team => <option value={team.id} key={team.id}>{team.name}</option>)}</select></Field>
            <Field label="Product SPOC"><select value={form.spocId} onChange={e => setForm({ ...form, spocId: e.target.value })} required><option value="">Select SPOC</option>{eligibleUsers.map(item => <option key={item.id} value={item.id}>{item.displayName || item.username}</option>)}</select></Field>
            <Field label="Status"><select value={form.status} onChange={e => setForm({ ...form, status: e.target.value })}><option>Active</option><option>Inactive</option></select></Field>
            <div className="field-wide"><FormActions busy={busy} onCancel={() => setEditing(null)} /></div>
          </form>
        </Card>
      )}
      <Card title="Products" description={loading ? "Loading product records…" : data.products.length + " product(s) configured"}>
        {loading ? <ModuleLoading label="Loading products…" /> : <DataTable columns={[
          { key: "name", label: "Product", render: row => <><strong>{row.name}</strong><div className="table-sub">{row.description || "—"}</div></> },
          { key: "team", label: "Owning team", render: row => data.teams.find(x => x.id === row.teamId)?.name || "—" },
          { key: "spoc", label: "Product SPOC", render: row => data.users.find(x => x.id === row.spocId)?.displayName || data.users.find(x => x.id === row.spocId)?.username || "—" },
          { key: "status", label: "Status", render: row => <StatusTag value={row.status || "Active"} /> },
          { key: "inventory", label: "Components", render: row => Number(data.inventoryCounts?.[row.id] || 0).toLocaleString() },
          { key: "actions", label: "Actions", render: row => <div className="table-actions"><button className="text-button" type="button" onClick={() => startEdit(row)}>Edit</button><button className="text-button danger-text" type="button" onClick={() => remove(row)}>Delete</button></div> }
        ]} rows={data.products} empty="No products have been configured." />}
      </Card>
    </section>
  );
}

function InventoryPage({ user }) {
  const [data, setData] = useState({ inventory: [], products: [], teams: [], users: [], total: 0, page: 1, pageSize: 50 });
  const [page, setPage] = useState(1);
  const [searchInput, setSearchInput] = useState("");
  const [search, setSearch] = useState("");
  const [teamFilter, setTeamFilter] = useState("");
  const [productFilter, setProductFilter] = useState("");
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [editing, setEditing] = useState(null);
  const [form, setForm] = useState({ productId: "", component: "", version: "", usedFor: "", environment: "", deployment: "", saasTeamId: "", saasSpocId: "", onPremTeamId: "", onPremSpocId: "" });
  const [upload, setUpload] = useState({ productId: "", file: null });
  const [uploadBusy, setUploadBusy] = useState(false);
  const [uploadKey, setUploadKey] = useState(0);
  const writable = canEdit(user);
  const loadRequestSequence = useRef(0);

  const load = useCallback(async () => {
    const requestId = ++loadRequestSequence.current;
    setLoading(true); setError("");
    try {
      const qs = queryString({ page, pageSize: 50, q: search, teamId: teamFilter, productId: productFilter });
      const result = await api("/api/inventory-items?" + qs);
      if (requestId === loadRequestSequence.current) setData(result);
    } catch (requestError) {
      if (requestId === loadRequestSequence.current) setError(shortError(requestError));
    } finally {
      if (requestId === loadRequestSequence.current) setLoading(false);
    }
  }, [page, search, teamFilter, productFilter]);
  useEffect(() => {
    void load();
    return () => { loadRequestSequence.current += 1; };
  }, [load]);

  const pendingIds = data.inventory.filter(item => ["Pending", "Processing", "Queued"].includes(String(item.analysisStatus || ""))).map(item => String(item.id));
  const pendingKey = pendingIds.join(",");
  useEffect(() => {
    if (!pendingKey) return undefined;
    let active = true;
    let polling = false;
    const poll = async () => {
      if (polling || document.visibilityState !== "visible") return;
      polling = true;
      try {
        const result = await api("/api/inventory-analysis-status?ids=" + encodeURIComponent(pendingKey));
        if (!active || !Array.isArray(result.items)) return;
        const byId = new Map(result.items.map(item => [String(item.id), item]));
        setData(previous => ({
          ...previous,
          inventory: previous.inventory.map(item => byId.has(String(item.id)) ? { ...item, ...byId.get(String(item.id)) } : item)
        }));
        if (result.items.length && result.items.every(item => !["Pending", "Processing", "Queued"].includes(String(item.analysisStatus || "")))) {
          setNotice("Inventory impact analysis completed. Updated findings are available in Impact Results.");
        }
      } catch (requestError) {
        if (active) setError(shortError(requestError));
      } finally { polling = false; }
    };
    poll();
    const timer = window.setInterval(poll, 5000);
    return () => { active = false; window.clearInterval(timer); };
  }, [pendingKey]);

  function startEdit(item = null) {
    setEditing(item?.id || "new");
    const product = item?.productId || data.products.find(p => p.name === item?.product)?.id || "";
    const deployment = item ? (item.deployment || (item.scope === "onprem" || /on.?prem/i.test(item.environment || "") ? "On-premise" : "SaaS")) : "";
    setForm({ productId: product, component: item?.component || "", version: item?.version || "", usedFor: item?.usedFor || "", environment: item?.environment || "", deployment, saasTeamId: item?.saasTeamId || item?.teamId || "", saasSpocId: item?.saasSpocId || item?.spocId || "", onPremTeamId: item?.onPremTeamId || item?.teamId || "", onPremSpocId: item?.onPremSpocId || item?.spocId || "" });
    setError(""); setNotice("");
  }
  async function save(event) {
    event.preventDefault();
    if (!form.productId || !form.component.trim()) { setError("Select a product and enter a component name."); return; }
    setBusy(true); setError("");
    try {
      if (editing === "new") {
        const { productId, ...item } = form;
        await api("/api/inventory-items", { method: "POST", body: { productId, items: [{ ...item, component: item.component.trim() }] } });
        setNotice("Component saved. Impact analysis has been queued automatically.");
      } else {
        await api("/api/inventory-items/" + editing, { method: "PUT", body: form });
        setNotice("Component updated. Impact analysis has been queued automatically.");
      }
      setEditing(null); await load();
    } catch (requestError) { setError(shortError(requestError)); }
    finally { setBusy(false); }
  }
  async function remove(item) {
    if (!window.confirm("Remove " + item.component + " from " + item.product + " inventory?")) return;
    setError("");
    try { await api("/api/inventory-items/" + item.id, { method: "DELETE" }); setNotice("Inventory component removed."); await load(); }
    catch (requestError) { setError(shortError(requestError)); }
  }
  function downloadTemplate() {
    const csv = "Component,Version,UsedFor,Environment,Deployment\nnginx,1.24.0,Web server,Production,SaaS\n";
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
    const url = window.URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = "product-inventory-template.csv";
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    window.URL.revokeObjectURL(url);
  }

  async function uploadCsv(event) {
    event.preventDefault(); setError(""); setNotice("");
    const product = data.products.find(item => item.id === upload.productId);
    if (!product) { setError("Select a product before uploading the CSV."); return; }
    if (!upload.file) { setError("Choose a CSV file to upload."); return; }
    if (upload.file.size > 10 * 1024 * 1024) { setError("The CSV is larger than the 10 MB upload limit. Split it into smaller files."); return; }
    setUploadBusy(true);
    try {
      const csv = await upload.file.text();
      const result = await api("/api/inventory-upload", { method: "POST", body: { csv, teamId: product.teamId, productId: product.id, spocId: product.spocId } });
      setNotice("Imported " + Number(result.imported || 0) + " component(s) for " + product.name + ". Impact analysis has been queued automatically.");
      setUpload({ productId: "", file: null }); setUploadKey(value => value + 1); await load();
    } catch (requestError) { setError(shortError(requestError)); }
    finally { setUploadBusy(false); }
  }
  const pageCount = Math.max(1, Math.ceil((data.total || 0) / 50));
  return (
    <section>
      <PageHeading eyebrow="COMPONENT CATALOG" title="Product Inventory" description="Maintain component versions and ownership. Saved changes queue impact analysis automatically."
        actions={<button type="button" className="primary-button" onClick={() => startEdit()} disabled={!writable}>+ Add component</button>} />
      <ModuleError error={error} retry={load} />
      {notice && <div className="success-notice">{notice}<button type="button" onClick={() => setNotice("")}>Dismiss</button></div>}
      {writable && <Card title="Bulk inventory upload" description="Upload CSV components into an existing product. Team and SPOC ownership are taken from the selected product.">
        <form className="module-form" onSubmit={uploadCsv}>
          <Field label="Product"><select required value={upload.productId} onChange={e => setUpload({ ...upload, productId: e.target.value })}><option value="">Select product</option>{data.products.filter(item => item.status !== "Inactive").map(item => <option key={item.id} value={item.id}>{item.name}</option>)}</select></Field>
          <Field label="CSV file"><input key={uploadKey} type="file" accept=".csv,text/csv" onChange={e => setUpload({ ...upload, file: e.target.files?.[0] || null })} /></Field>
          <div className="field-wide inline-upload-actions"><span className="table-sub">Expected columns: Component, Version, UsedFor, Environment, Deployment (SaaS / On-premise / Both / None) · Maximum 10 MB per upload</span><div><button className="secondary-button" type="button" onClick={downloadTemplate}>Download CSV template</button><button className="primary-button" type="submit" disabled={uploadBusy}>{uploadBusy ? "Uploading…" : "Upload and analyze"}</button></div></div>
        </form>
      </Card>}
      <Card title="Inventory records" description={data.total.toLocaleString() + " component(s) · database pagination · 50 per page"}
        actions={<form className="inline-search" onSubmit={e => { e.preventDefault(); setPage(1); setSearch(searchInput.trim()); }}><select aria-label="Filter team" value={teamFilter} onChange={e => { setPage(1); setTeamFilter(e.target.value); }}><option value="">All teams</option>{data.teams.map(team => <option key={team.id} value={team.id}>{team.name}</option>)}</select><select aria-label="Filter product" value={productFilter} onChange={e => { setPage(1); setProductFilter(e.target.value); }}><option value="">All products</option>{data.products.map(product => <option key={product.id} value={product.id}>{product.name}</option>)}</select><input aria-label="Search inventory" placeholder="Search product or component" value={searchInput} onChange={e => setSearchInput(e.target.value)} /><button type="submit" className="secondary-button">Search</button></form>}>
        {loading ? <ModuleLoading label="Loading inventory…" /> : <DataTable columns={[
          { key: "product", label: "Product" },
          { key: "component", label: "Component", render: row => <><strong>{row.component}</strong><div className="table-sub">{row.usedFor || "—"}</div></> },
          { key: "version", label: "Version" },
          { key: "environment", label: "Environment" },
          { key: "deployment", label: "Deployment", render: row => row.deployment || "SaaS" },
          { key: "analysisStatus", label: "Impact analysis", render: row => <StatusTag value={row.analysisStatus || "Not run"} /> },
          { key: "updatedAt", label: "Updated", render: row => dateLabel(row.updatedAt) },
          { key: "actions", label: "Actions", render: row => writable ? <div className="table-actions"><button className="text-button" type="button" onClick={() => startEdit(row)}>Edit</button><button className="text-button danger-text" type="button" onClick={() => remove(row)}>Remove</button></div> : "Read only" }
        ]} rows={data.inventory} empty="No inventory components match this search." />}
        <div className="pagination-row"><span>Page {data.page || page} of {pageCount} · {data.total.toLocaleString()} records</span><div><button className="secondary-button" type="button" disabled={page <= 1 || loading} onClick={() => setPage(value => Math.max(1, value - 1))}>Previous</button><button className="secondary-button" type="button" disabled={page >= pageCount || loading} onClick={() => setPage(value => Math.min(pageCount, value + 1))}>Next</button></div></div>
      </Card>
      {editing && <Card title={editing === "new" ? "Add inventory component" : "Edit inventory component"} description="Product team and SPOC ownership are applied by the backend.">
        <form className="module-form" onSubmit={save}>
          <Field label="Product"><select required value={form.productId} onChange={e => { const product=data.products.find(p=>p.id===e.target.value); setForm({ ...form, productId: e.target.value, saasTeamId: product?.teamId || "", saasSpocId: product?.spocId || "", onPremTeamId: product?.teamId || "", onPremSpocId: product?.spocId || "" }); }}><option value="">Select product</option>{data.products.filter(p => p.status !== "Inactive").map(p => <option key={p.id} value={p.id}>{p.name}</option>)}</select></Field>
          <Field label="Component name"><input required value={form.component} onChange={e => setForm({ ...form, component: e.target.value })} /></Field>
          <Field label="Version"><input value={form.version} onChange={e => setForm({ ...form, version: e.target.value })} /></Field>
          <Field label="Used for"><input value={form.usedFor} onChange={e => setForm({ ...form, usedFor: e.target.value })} /></Field>
          <Field label="Environment"><input placeholder="Production, UAT, Development…" value={form.environment} onChange={e => setForm({ ...form, environment: e.target.value })} /></Field>
          <Field label="Deployment type"><select required value={form.deployment} onChange={e => setForm({ ...form, deployment: e.target.value })}><option value="">Select deployment</option><option value="SaaS">SaaS</option><option value="On-premise">On-premise</option><option value="Both">Both</option><option value="None">None</option></select></Field>
          {form.deployment === "Both" && <>
            <div className="field-wide"><strong>SaaS ownership</strong><div className="table-sub">Choose the team and SPOC responsible for the SaaS deployment.</div></div>
            <Field label="SaaS team"><select required value={form.saasTeamId} onChange={e => setForm({ ...form, saasTeamId: e.target.value, saasSpocId: "" })}><option value="">Select team</option>{data.teams.map(team => <option key={team.id} value={team.id}>{team.name}</option>)}</select></Field>
            <Field label="SaaS SPOC"><select required value={form.saasSpocId} onChange={e => setForm({ ...form, saasSpocId: e.target.value })}><option value="">Select SPOC</option>{data.users.filter(person => person.active !== false && (person.teamIds || []).map(String).includes(String(form.saasTeamId))).map(person => <option key={person.id} value={person.id}>{person.displayName || person.username}</option>)}</select></Field>
            <div className="field-wide"><strong>On-premise ownership</strong><div className="table-sub">Choose the team and SPOC responsible for the On-premise deployment.</div></div>
            <Field label="On-premise team"><select required value={form.onPremTeamId} onChange={e => setForm({ ...form, onPremTeamId: e.target.value, onPremSpocId: "" })}><option value="">Select team</option>{data.teams.map(team => <option key={team.id} value={team.id}>{team.name}</option>)}</select></Field>
            <Field label="On-premise SPOC"><select required value={form.onPremSpocId} onChange={e => setForm({ ...form, onPremSpocId: e.target.value })}><option value="">Select SPOC</option>{data.users.filter(person => person.active !== false && (person.teamIds || []).map(String).includes(String(form.onPremTeamId))).map(person => <option key={person.id} value={person.id}>{person.displayName || person.username}</option>)}</select></Field>
          </>}
          <div className="field-wide"><FormActions busy={busy} onCancel={() => setEditing(null)} /></div>
        </form>
      </Card>}
    </section>
  );
}

function ThreatIntelligencePage({ user, section = "feeds" }) {
  const admin = elevated(user);
  const isFeeds = section === "feeds";
  const isSources = section === "sources";
  const isPriority = section === "priority";
  const [sources, setSources] = useState([]);
  const [feedHistory, setFeedHistory] = useState([]);
  const [schedule, setSchedule] = useState({ autoRefresh: false, refreshMinutes: 15 });
  const [status, setStatus] = useState({});
  const [epss, setEpss] = useState(null);
  const [priorityRules, setPriorityRules] = useState({ critical: { cvss: 9 }, high: { cvss: 7 }, medium: { cvss: 4 }, low: { cvss: 0.1 }, epssThreshold: 0.1 });
  const [notifyPriorities, setNotifyPriorities] = useState(["Critical", "High"]);
  const [priorityTab,setPriorityTab] = useState("general");
  const [criticalRiskSettings,setCriticalRiskSettings] = useState({cvssThreshold:9,severity:"Critical"});
  const [feedConfig, setFeedConfig] = useState({ minCvss: 0, lookbackDays: 30, watchMin: 7, majorMin: 7, newsNeeded: 2, useKev: true, useEuvd: true, includeAllKev: false, autoPromote: false, autoScan: false, majorList: "", nvdApiKeyConfigured: false });
  const [nvdApiKey, setNvdApiKey] = useState("");
  const [rssText, setRssText] = useState("");
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [sourceForm, setSourceForm] = useState(null);

  const load = useCallback(async () => {
    setError("");
    setLoading(true);
    try {
      if (isFeeds) {
        const feedStatus = await api("/api/feeds/status");
        setStatus(feedStatus || {});
        if (admin) {
          const [scheduleValue, epssValue, configValue] = await Promise.all([
            api("/api/schedule"), api("/api/epss/status"), api("/api/config")
          ]);
          setSchedule({ autoRefresh: !!scheduleValue.autoRefresh, refreshMinutes: Number(scheduleValue.refreshMinutes) || 15, lastRun: scheduleValue.lastRun, nextRun: scheduleValue.nextRun });
          setEpss(epssValue || null);
          const settings = configValue?.settings || {};
          setFeedConfig({
            minCvss: Number(settings.minCvss ?? 0),
            lookbackDays: Number(settings.lookbackDays ?? 30),
            watchMin: Number(settings.watchMin ?? 7),
            majorMin: Number(settings.majorMin ?? 7),
            newsNeeded: Number(settings.newsNeeded ?? 2),
            useKev: settings.useKev !== false,
            useEuvd: settings.useEuvd !== false,
            includeAllKev: !!settings.includeAllKev,
            autoPromote: !!settings.autoPromote,
            autoScan: !!settings.autoScan,
            majorList: Array.isArray(settings.majorList) ? settings.majorList.join(", ") : String(settings.majorList || ""),
            nvdApiKeyConfigured: settings.nvdApiKey === "********"
          });
          setRssText((settings.rssFeeds || []).map(item => (item.name || "") + " | " + (item.url || "")).join("\n"));
        }
      } else if (isSources && admin) {
        const [catalog, history] = await Promise.all([api("/api/source-catalog"), api("/api/feed-history")]);
        setSources(catalog?.sources || []);
        setFeedHistory(history?.items || []);
      } else if (isPriority && admin) {
        const [rules,criticalRisk] = await Promise.all([api("/api/priority-rules"),api("/api/critical-advisory-risk-prioritization")]);
        setPriorityRules(rules?.priorityRules || { critical: { cvss: 9 }, high: { cvss: 7 }, medium: { cvss: 4 }, low: { cvss: 0.1 }, epssThreshold: 0.1 });
        setNotifyPriorities(rules?.notifyPriorities || ["Critical", "High"]);
        setCriticalRiskSettings(criticalRisk?.settings || {cvssThreshold:9,severity:"Critical"});
      }
    } catch (requestError) { setError(shortError(requestError)); }
    finally { setLoading(false); }
  }, [admin, isFeeds, isSources, isPriority]);
  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    if (!isFeeds) return undefined;
    let active = true;
    let inFlight = false;
    const refreshFeedState = async () => {
      if (!active || inFlight || document.visibilityState !== "visible") return;
      inFlight = true;
      try {
        const pollSignal = AbortSignal.timeout(10000);
        const [latestStatus, latestSchedule] = await Promise.all([
          api("/api/feeds/status", { signal: pollSignal }),
          admin ? api("/api/schedule", { signal: pollSignal }) : Promise.resolve(null)
        ]);
        if (!active) return;
        setStatus({ ...(latestStatus || {}), pollingError: "" });
        // lastRun is persisted by the backend after a completed feed collection.
        // Refresh only the timestamp fields so polling never overwrites unsaved form edits.
        if (latestSchedule) {
          setSchedule(current => ({
            ...current,
            lastRun: latestSchedule.lastRun || null,
            nextRun: latestSchedule.nextRun || null
          }));
        }
      } catch (pollError) {
        // Keep the last known values, but surface a polling failure instead of silently
        // leaving a stale "Running" indicator on screen.
        if (active) setStatus(current => ({ ...current, pollingError: shortError(pollError) }));
      } finally {
        inFlight = false;
      }
    };
    void refreshFeedState();
    const timer = window.setInterval(refreshFeedState, 15000);
    const onVisibilityChange = () => {
      if (document.visibilityState === "visible") void refreshFeedState();
    };
    document.addEventListener("visibilitychange", onVisibilityChange);
    return () => {
      active = false;
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibilityChange);
    };
  }, [admin, isFeeds]);

  async function refreshFeeds() {
    setBusy(true); setError(""); setNotice("");
    try {
      const result = await api("/api/feeds/refresh", { method: "POST", body: {} });
      setStatus(result.feedStatus || { running: !!result.running, phase: result.message });
      setNotice(result.message || "Threat feed refresh started.");
      setLoading(false);
    } catch (requestError) { setError(shortError(requestError)); }
    finally { setBusy(false); }
  }
  async function saveSchedule(event) {
    event.preventDefault(); setBusy(true); setError("");
    try {
      const result = await api("/api/schedule", { method: "POST", body: schedule });
      setSchedule(value => ({ ...value, ...result })); setNotice("Feed refresh schedule saved.");
    } catch (requestError) { setError(shortError(requestError)); }
    finally { setBusy(false); }
  }
  async function testRss() {
    setError(""); setNotice("");
    const line = rssText.split(/\r?\n/).map(value => value.trim()).find(Boolean);
    if (!line) { setError("Enter an RSS / Atom feed before testing it."); return; }
    const parts = line.split("|");
    const url = (parts.length > 1 ? parts.slice(1).join("|") : parts[0]).trim();
    if (!/^https?:\/\//i.test(url)) { setError("Enter a valid HTTP or HTTPS RSS / Atom URL."); return; }
    setBusy(true);
    try {
      const result = await api("/api/feeds/test-rss", { method: "POST", body: { url } });
      setNotice("RSS feed test completed. " + Number(result.items || result.recordsFound || 0).toLocaleString() + " item(s) detected.");
    } catch (requestError) { setError(shortError(requestError)); }
    finally { setBusy(false); }
  }

  async function saveFeedConfig(event) {
    event.preventDefault(); setBusy(true); setError(""); setNotice("");
    const rssFeeds = [];
    for (const line of rssText.split(/\r?\n/).map(value => value.trim()).filter(Boolean)) {
      const parts = line.split("|");
      const url = (parts.length > 1 ? parts.slice(1).join("|") : parts[0]).trim();
      const name = (parts.length > 1 ? parts[0] : parts[0]).trim();
      if (!/^https?:\/\//i.test(url)) {
        setBusy(false); setError("Every RSS / Atom entry must contain a valid HTTP or HTTPS URL."); return;
      }
      rssFeeds.push({ name: name || url, url, enabled: true });
    }
    const body = {
      minCvss: Number(feedConfig.minCvss), lookbackDays: Number(feedConfig.lookbackDays),
      watchMin: Number(feedConfig.watchMin), majorMin: Number(feedConfig.majorMin),
      newsNeeded: Number(feedConfig.newsNeeded), useKev: !!feedConfig.useKev,
      useEuvd: !!feedConfig.useEuvd, includeAllKev: !!feedConfig.includeAllKev,
      autoPromote: !!feedConfig.autoPromote, autoScan: !!feedConfig.autoScan,
      majorList: String(feedConfig.majorList || "").split(",").map(value => value.trim()).filter(Boolean),
      rssFeeds
    };
    if (nvdApiKey.trim()) body.nvdApiKey = nvdApiKey.trim();
    try {
      await api("/api/config", { method: "POST", body });
      setNvdApiKey("");
      setNotice("Threat feed configuration saved.");
      await load();
    } catch (requestError) { setError(shortError(requestError)); }
    finally { setBusy(false); }
  }

  async function savePriorityRules(event) {
    event.preventDefault(); setBusy(true); setError(""); setNotice("");
    try {
      await api("/api/priority-rules", { method: "POST", body: { priorityRules, notifyPriorities } });
      setNotice("Risk prioritisation rules saved. Existing advisory and Impact Results priorities have been recalculated.");
    } catch (requestError) { setError(shortError(requestError)); }
    finally { setBusy(false); }
  }
  async function saveCriticalRiskSettings(event) {
    event.preventDefault(); setBusy(true); setError(""); setNotice("");
    try {
      const result=await api("/api/critical-advisory-risk-prioritization",{method:"PUT",body:{cvssThreshold:Number(criticalRiskSettings.cvssThreshold)}});
      setCriticalRiskSettings(result.settings || criticalRiskSettings);
      setNotice("Critical Advisory Management risk prioritization settings saved. Existing cases are filtered using the new threshold.");
    } catch (requestError) { setError(shortError(requestError)); }
    finally { setBusy(false); }
  }
  async function toggleSource(source, enabled) {
    setError("");
    try {
      if (source.id === "certin") {
        const customSources = sources.filter(item => !item.builtIn);
        const existing = customSources.findIndex(item => item.id === "certin");
        const certin = { ...source, enabled };
        if (existing >= 0) customSources[existing] = certin;
        else customSources.push(certin);
        await api("/api/source-catalog", { method: "POST", body: { customSources } });
      } else if (source.builtIn) {
        const sourceEnabled = Object.fromEntries(sources.filter(item => item.builtIn && item.id !== "certin").map(item => [item.id, item.id === source.id ? enabled : item.enabled]));
        await api("/api/source-catalog", { method: "POST", body: { sourceEnabled } });
      } else {
        const customSources = sources.filter(item => !item.builtIn).map(item => item.id === source.id ? { ...item, enabled } : item);
        await api("/api/source-catalog", { method: "POST", body: { customSources } });
      }
      await load(); setNotice(source.name + (enabled ? " enabled." : " disabled."));
    } catch (requestError) { setError(shortError(requestError)); }
  }
  async function removeSource(source) {
    if (!window.confirm("Remove custom source " + source.name + "?")) return;
    try {
      const customSources = sources.filter(item => !item.builtIn && item.id !== source.id);
      await api("/api/source-catalog", { method: "POST", body: { customSources } });
      await load(); setNotice("Custom source removed.");
    } catch (requestError) { setError(shortError(requestError)); }
  }
  async function refreshEpss() {
    setBusy(true); setError(""); setNotice("");
    try {
      const result = await api("/api/epss/refresh", { method: "POST", body: {} });
      setEpss(await api("/api/epss/status"));
      if (result.feedStatus) setStatus(result.feedStatus);
      setNotice("EPSS synchronization completed.");
    } catch (requestError) { setError(shortError(requestError)); }
    finally { setBusy(false); }
  }
  async function saveSource(event) {
    event.preventDefault();
    if (!sourceForm?.name?.trim() || !/^https?:\/\//i.test(sourceForm.url || "")) { setError("Enter a source name and a valid HTTP or HTTPS URL."); return; }
    setBusy(true); setError("");
    try {
      const customSources = sources.filter(item => !item.builtIn).map(item => item.id === sourceForm.id ? sourceForm : item);
      if (!sourceForm.id) customSources.push({ ...sourceForm, id: "custom-" + Date.now() });
      await api("/api/source-catalog", { method: "POST", body: { customSources } });
      setSourceForm(null); await load(); setNotice("Custom source saved.");
    } catch (requestError) { setError(shortError(requestError)); }
    finally { setBusy(false); }
  }
  async function testSource() {
    try {
      const result = await api("/api/source-test", { method: "POST", body: { url: sourceForm.url, listingUrl: sourceForm.listingUrl, type: sourceForm.type, parser: sourceForm.parser } });
      setNotice("Source test completed: " + result.recordsFound + " record(s) detected.");
    } catch (requestError) { setError(shortError(requestError)); }
  }

  const pageHeading = isSources
    ? { eyebrow: "INTELLIGENCE OPERATIONS", title: "Source Catalog", description: "Manage integrated and custom advisory sources, and review source refresh history." }
    : isPriority
      ? { eyebrow: "RISK GOVERNANCE", title: "Risk Prioritization", description: "Configure CVSS and EPSS thresholds and the priorities that trigger notification workflows." }
      : { eyebrow: "THREAT FEED OPERATIONS", title: "Threat Feeds", description: "Monitor threat source health, feed refresh activity, and daily FIRST EPSS synchronization." };

  return (
    <section className={"feed-module feed-module-" + section}>
      <PageHeading eyebrow={pageHeading.eyebrow} title={pageHeading.title} description={pageHeading.description}
        actions={isFeeds ? <button className="primary-button" type="button" onClick={refreshFeeds} disabled={busy || !canEdit(user)}>{busy ? "Starting…" : "↻ Refresh all feeds"}</button> : isSources ? <div className="heading-actions"><button className="secondary-button" type="button" onClick={load}>↻ Refresh catalog</button><button className="primary-button" type="button" onClick={() => setSourceForm({ name: "", type: "RSS / Atom", url: "", listingUrl: "", parser: "generic-rss", intervalMinutes: 30, enabled: true })}>+ Add custom source</button></div> : null} />
      <ModuleError error={error} retry={load} />
      {notice && <div className="success-notice">{notice}<button type="button" onClick={() => setNotice("")}>Dismiss</button></div>}

      {isFeeds && <>
        <div className="metric-grid module-metrics">
          <MetricCardModule title="Refresh status" value={status.running ? "Running" : status.lastError ? "Needs attention" : "Idle"} detail={status.pollingError || status.phase || status.lastStatus || "No refresh currently running"} />
          <MetricCardModule title="New advisories" value={status.lastResult?.added ?? 0} detail="Added in the latest completed refresh" />
          <MetricCardModule title="Updated advisories" value={status.lastResult?.updated ?? 0} detail="Updated in the latest completed refresh" />
          <MetricCardModule title="Last completed" value={dateLabel(schedule.lastRun || status.lastCompletedAt)} detail={status.lastError || "Last successful threat-feed collection"} />
        </div>
        {status.running && <div className="refresh-progress"><span className="loader" /><div><strong>Feed refresh in progress</strong><p>{status.pollingError || status.phase || "Fetching advisory sources and updating EPSS scores."}</p></div></div>}
        {admin && <Card title="Automatic refresh schedule" description="Configure background collection. The supported interval is 15–1,440 minutes; EPSS synchronization runs independently every 24 hours.">
          <form className="inline-settings-form" onSubmit={saveSchedule}>
            <label className="inline-check"><input type="checkbox" checked={schedule.autoRefresh} onChange={e => setSchedule({ ...schedule, autoRefresh: e.target.checked })} /> Enable automatic refresh</label>
            <Field label="Refresh interval (minutes)"><input type="number" min="15" max="1440" step="1" value={schedule.refreshMinutes} onChange={e => setSchedule({ ...schedule, refreshMinutes: Number(e.target.value) })} /></Field>
            <button className="primary-button" type="submit" disabled={busy}>Save schedule</button>
            <span className="table-sub">Last run: {dateLabel(schedule.lastRun)} · Next run: {dateLabel(schedule.nextRun)}</span>
          </form>
        </Card>}
        {admin && <Card title="FIRST EPSS synchronization" description="Daily synchronization of the FIRST Exploit Prediction Scoring System dataset."
          actions={<button type="button" className="secondary-button" onClick={refreshEpss} disabled={busy}>Refresh EPSS scores</button>}>
          {epss ? <div className="details-grid"><div><span>State</span><strong>{epss.lastStatus || "Not run"}</strong></div><div><span>Scores downloaded</span><strong>{Number(epss.scoresDownloaded || 0).toLocaleString()}</strong></div><div><span>Advisories updated</span><strong>{Number(epss.advisoriesUpdated || 0).toLocaleString()}</strong></div><div><span>Results updated</span><strong>{Number(epss.resultsUpdated || 0).toLocaleString()}</strong></div><div><span>Last sync</span><strong>{dateLabel(epss.lastSync)}</strong></div><div><span>Next sync</span><strong>{dateLabel(epss.nextSync)}</strong></div><div><span>Score date</span><strong>{epss.scoreDate || "—"}</strong></div></div> : <EmptyRows>EPSS status is unavailable.</EmptyRows>}
          {epss?.lastError && <div className="subtle-note">{epss.lastError}</div>}
        </Card>}
        {admin && <Card title="Feed configuration" description="Configure feed collection, CVSS filtering, KEV / EUVD enrichment, promotion behaviour, and optional NVD / RSS sources.">
          <form className="module-form" onSubmit={saveFeedConfig}>
            <Field label="Minimum CVSS to track"><input type="number" min="0" max="10" step="0.1" value={feedConfig.minCvss} onChange={e => setFeedConfig({ ...feedConfig, minCvss: e.target.value })} /></Field>
            <Field label="Lookback days"><input type="number" min="1" max="365" value={feedConfig.lookbackDays} onChange={e => setFeedConfig({ ...feedConfig, lookbackDays: e.target.value })} /></Field>
            <Field label="Corroborated CVSS threshold"><input type="number" min="0" max="10" step="0.1" value={feedConfig.watchMin} onChange={e => setFeedConfig({ ...feedConfig, watchMin: e.target.value })} /></Field>
            <Field label="Major component CVSS threshold"><input type="number" min="0" max="10" step="0.1" value={feedConfig.majorMin} onChange={e => setFeedConfig({ ...feedConfig, majorMin: e.target.value })} /></Field>
            <Field label="RSS sources needed to corroborate"><input type="number" min="1" max="20" value={feedConfig.newsNeeded} onChange={e => setFeedConfig({ ...feedConfig, newsNeeded: e.target.value })} /></Field>
            <Field label="NVD API key (optional)"><input type="password" autoComplete="new-password" value={nvdApiKey} onChange={e => setNvdApiKey(e.target.value)} placeholder={feedConfig.nvdApiKeyConfigured ? "Configured — leave blank to keep current key" : "Paste NVD API key"} /></Field>
            <Field label="Major component watchlist (comma-separated)" wide><textarea rows="3" value={feedConfig.majorList} onChange={e => setFeedConfig({ ...feedConfig, majorList: e.target.value })} /></Field>
            <div className="field-wide settings-toggle-grid">
              <label className="inline-check"><input type="checkbox" checked={feedConfig.useKev} onChange={e => setFeedConfig({ ...feedConfig, useKev: e.target.checked })} /> Enable CISA KEV</label>
              <label className="inline-check"><input type="checkbox" checked={feedConfig.useEuvd} onChange={e => setFeedConfig({ ...feedConfig, useEuvd: e.target.checked })} /> Enable ENISA EUVD</label>
              <label className="inline-check"><input type="checkbox" checked={feedConfig.includeAllKev} onChange={e => setFeedConfig({ ...feedConfig, includeAllKev: e.target.checked })} /> Include all KEV entries</label>
              <label className="inline-check"><input type="checkbox" checked={feedConfig.autoPromote} onChange={e => setFeedConfig({ ...feedConfig, autoPromote: e.target.checked })} /> Auto-promote advisories</label>
              <label className="inline-check"><input type="checkbox" checked={feedConfig.autoScan} onChange={e => setFeedConfig({ ...feedConfig, autoScan: e.target.checked })} /> Auto-scan after promotion</label>
            </div>
            <Field label="RSS / Atom feeds — one per line: Feed name | URL" wide><textarea rows="5" value={rssText} onChange={e => setRssText(e.target.value)} placeholder={"The Hacker News | https://example.com/security/rss.xml"} /></Field>
            <div className="field-wide module-form-actions"><span className="table-sub">Saved API keys are masked by the server. Leave the NVD key blank to retain the configured value.</span><button className="secondary-button" type="button" onClick={testRss} disabled={busy}>Test first RSS feed</button><button className="primary-button" type="submit" disabled={busy}>{busy ? "Saving…" : "Save feed configuration"}</button></div>
          </form>
        </Card>}
      </>}

      {isSources && admin && <>
        <Card title="Configured threat sources" description="Enable or disable integrated sources and maintain custom RSS / Atom, website, and API sources.">
          {loading ? <ModuleLoading /> : <DataTable columns={[
            { key: "name", label: "Source", render: row => <><strong>{row.name}</strong><div className="table-sub">{row.type} · {row.builtIn ? "Built-in" : "Custom"}</div></> },
            { key: "url", label: "Source URL", render: row => <a href={row.url} target="_blank" rel="noreferrer">{row.url}</a> },
            { key: "enabled", label: "State", render: row => <StatusTag value={row.enabled ? "Enabled" : "Disabled"} /> },
            { key: "lastStatus", label: "Last result", render: row => row.lastStatus || "Not run" },
            { key: "lastChecked", label: "Last checked", render: row => dateLabel(row.lastChecked) },
            { key: "actions", label: "Actions", render: row => <div className="table-actions"><label className="toggle-label"><input type="checkbox" checked={row.enabled !== false} onChange={e => toggleSource(row, e.target.checked)} /> Enabled</label>{!row.builtIn && <><button type="button" className="text-button" onClick={() => setSourceForm({ ...row })}>Edit</button><button type="button" className="text-button danger-text" onClick={() => removeSource(row)}>Remove</button></>}</div> }
          ]} rows={sources} empty="No feed sources are configured." />}
        </Card>
        <Card title="Source refresh history" description="Recent persisted refresh runs, including record counts and processing logs."
          actions={<button className="secondary-button" type="button" onClick={load}>↻ Refresh history</button>}>
          {loading ? <ModuleLoading /> : <DataTable columns={[
            { key: "source", label: "Source / operation" },
            { key: "time", label: "Completed", render: row => dateLabel(row.time) },
            { key: "candidates", label: "Candidates", render: row => Number(row.candidates || 0).toLocaleString() },
            { key: "added", label: "Added", render: row => Number(row.added || 0).toLocaleString() },
            { key: "updated", label: "Updated", render: row => Number(row.updated || 0).toLocaleString() },
            { key: "removed", label: "Retired", render: row => Number(row.removed || 0).toLocaleString() },
            { key: "log", label: "Processing log", render: row => Array.isArray(row.log) && row.log.length ? <details className="feed-log-details"><summary>View {row.log.length} log line(s)</summary><div>{row.log.map((entry, index) => <p key={index}>{entry}</p>)}</div></details> : "—" }
          ]} rows={feedHistory} empty="No source refresh history has been recorded yet." />}
        </Card>
        {sourceForm && <Card title={sourceForm.id ? "Edit source" : "Add custom source"}>
          <form className="module-form" onSubmit={saveSource}>
            <Field label="Source name"><input required value={sourceForm.name} onChange={e => setSourceForm({ ...sourceForm, name: e.target.value })} /></Field>
            <Field label="Source type"><select value={sourceForm.type} onChange={e => setSourceForm({ ...sourceForm, type: e.target.value })}><option>RSS / Atom</option><option>Website Monitoring</option><option>API / JSON</option></select></Field>
            <Field label="Source URL"><input required type="url" value={sourceForm.url} onChange={e => setSourceForm({ ...sourceForm, url: e.target.value })} /></Field>
            <Field label="Advisory listing URL"><input type="url" value={sourceForm.listingUrl || ""} onChange={e => setSourceForm({ ...sourceForm, listingUrl: e.target.value })} /></Field>
            <Field label="Parser"><select value={sourceForm.parser || "generic-rss"} onChange={e => setSourceForm({ ...sourceForm, parser: e.target.value })}><option value="generic-rss">RSS / Atom</option><option value="certin">CERT-In</option><option value="generic-html">Generic HTML</option><option value="generic-json">Generic JSON</option></select></Field>
            <Field label="Interval (minutes)"><input type="number" min="15" value={sourceForm.intervalMinutes || 30} onChange={e => setSourceForm({ ...sourceForm, intervalMinutes: Number(e.target.value) })} /></Field>
            <label className="inline-check"><input type="checkbox" checked={sourceForm.enabled !== false} onChange={e => setSourceForm({ ...sourceForm, enabled: e.target.checked })} /> Source enabled</label>
            <div className="field-wide module-form-actions"><button className="secondary-button" type="button" onClick={testSource}>Test source</button><FormActions busy={busy} onCancel={() => setSourceForm(null)} /></div>
          </form>
        </Card>}
      </>}

      {isPriority && admin && <div className="module-tabs legacy-module-tabs" role="tablist" aria-label="Risk prioritization settings">
        <button className={priorityTab === "general" ? "active" : ""} onClick={() => setPriorityTab("general")} type="button" role="tab" aria-selected={priorityTab === "general"}>Risk Prioritization</button>
        <button className={priorityTab === "critical-advisory" ? "active" : ""} onClick={() => setPriorityTab("critical-advisory")} type="button" role="tab" aria-selected={priorityTab === "critical-advisory"}>Critical Advisory Management Risk Prioritization</button>
      </div>}
      {isPriority && admin && priorityTab === "critical-advisory" && <Card title="Critical Advisory Management Risk Prioritization" description="SaaS / On-premises inventory matching determines Critical Advisory Management eligibility. These dedicated thresholds prioritize cases inside this module and do not exclude inventory-matched cases.">
        <form className="module-form" onSubmit={saveCriticalRiskSettings}>
          <Field label="Minimum CVSS score">
            <input type="number" min="0" max="10" step="0.1" required value={criticalRiskSettings.cvssThreshold} onChange={e=>setCriticalRiskSettings(value=>({...value,cvssThreshold:e.target.value}))}/>
          </Field>
          <Field label="Required reported severity"><input value="Critical" readOnly /></Field>
          <div className="field-wide subtle-note">Eligibility rule: reported severity must be Critical AND CVSS must be greater than or equal to the configured threshold. Default threshold: 9.0. EPSS, KEV and exploitability indicators do not override this rule.</div>
          <div className="field-wide module-form-actions"><button className="primary-button" type="submit" disabled={busy}>{busy ? "Saving…" : "Save Critical Advisory threshold"}</button></div>
        </form>
      </Card>}
      {isPriority && admin && priorityTab === "general" && <Card title="Priority thresholds" description="CISA KEV always takes precedence and is classified Critical. EPSS at or above the configured threshold raises the priority of a vulnerability with exploitation likelihood evidence.">
        <form className="module-form" onSubmit={savePriorityRules}>
          {["critical", "high", "medium", "low"].map(level => <Field key={level} label={level[0].toUpperCase() + level.slice(1) + " CVSS threshold (0–10)"}>
            <input type="number" min="0" max="10" step="0.1" value={priorityRules[level]?.cvss ?? 0} onChange={e => setPriorityRules(value => ({ ...value, [level]: { cvss: Number(e.target.value) } }))} />
          </Field>)}
          <Field label="High EPSS threshold (0–1)"><input type="number" min="0" max="1" step="0.01" value={priorityRules.epssThreshold ?? 0.1} onChange={e => setPriorityRules(value => ({ ...value, epssThreshold: Number(e.target.value) }))} /></Field>
          <Field label="Priorities requiring notification"><div className="priority-checks">{["Critical", "High", "Medium", "Low"].map(level => <label className="inline-check" key={level}><input type="checkbox" checked={notifyPriorities.includes(level)} onChange={e => setNotifyPriorities(items => e.target.checked ? [...items, level] : items.filter(item => item !== level))} /> {level}</label>)}</div></Field>
          <div className="field-wide module-form-actions"><span className="table-sub">CVSS uses a 0–10 scale. EPSS is a probability from 0 to 1. Missing EPSS is not treated as zero risk.</span><button className="primary-button" type="submit" disabled={busy}>{busy ? "Saving…" : "Save prioritization rules"}</button></div>
        </form>
      </Card>}
    </section>
  );
}

function MetricCardModule({ title, value, detail }) {
  return <article className="metric-card"><div className="metric-top"><span>{title}</span></div><strong className="module-metric-value">{value}</strong><small>{detail}</small></article>;
}

function ThreatIntelligenceNewsPage() {
  const [items, setItems] = useState([]);
  const [sources, setSources] = useState([]);
  const [search, setSearch] = useState("");
  const [source, setSource] = useState("");
  const [days, setDays] = useState("30");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [total, setTotal] = useState(0);
  const [unread, setUnread] = useState(0);
  const [severity, setSeverity] = useState("");
  const [exploitedOnly, setExploitedOnly] = useState(false);
  const [correlatedOnly, setCorrelatedOnly] = useState(false);
  const [intelligence, setIntelligence] = useState({ correlatedArticles: 0, articlesWithKnownExploits: 0, linkedAdvisories: 0, linkedFindings: 0 });
  const [page, setPage] = useState(1);
  const loadRequestSequence = useRef(0);
  const load = useCallback(async () => {
    const requestId = ++loadRequestSequence.current;
    setError("");
    try {
      const params = new URLSearchParams({ q: search.trim(), source, days, page: String(page), pageSize: "25", severity, exploited: String(exploitedOnly), correlated: String(correlatedOnly) });
      const result = await api("/api/threat-intelligence/news?" + params.toString());
      if (requestId !== loadRequestSequence.current) return;
      setItems(result.items || []); setSources(result.sources || []);
      setTotal(Number(result.total) || 0); setUnread(Number(result.unread) || 0); setIntelligence(result.intelligence || { correlatedArticles: 0, articlesWithKnownExploits: 0, linkedAdvisories: 0, linkedFindings: 0 });
    } catch (e) {
      if (requestId === loadRequestSequence.current) setError(shortError(e));
    } finally {
      if (requestId === loadRequestSequence.current) setLoading(false);
    }
  }, [search, source, days, page, severity, exploitedOnly, correlatedOnly]);
  useEffect(() => {
    setLoading(true);
    const timer = window.setTimeout(load, 250);
    return () => {
      window.clearTimeout(timer);
      loadRequestSequence.current += 1;
    };
  }, [load]);
  useEffect(() => {
    const timer = window.setInterval(() => { if (document.visibilityState === "visible") load(); }, 60000);
    return () => window.clearInterval(timer);
  }, [load]);
  async function markRead(item) {
    if (item.isRead) return;
    try {
      await api("/api/threat-intelligence/news/read", { method: "POST", body: { id: item.id } });
      setItems(rows => rows.map(row => row.id === item.id ? { ...row, isRead: true } : row));
      setUnread(value => Math.max(0, value - 1));
    } catch (e) { setError(shortError(e)); }
  }
  return <section className="news-module">
    <PageHeading eyebrow="THREAT INTELLIGENCE" title="Threat Intelligence News" description="Latest security research, threat reports and vulnerability news collected from your configured RSS sources."
      actions={<button className="secondary-button" type="button" onClick={() => { setLoading(true); load(); }}>↻ Refresh</button>} />
    <div className="news-summary-row">
      <div className="news-summary-card"><span>Articles found</span><strong>{total.toLocaleString()}</strong></div>
      <div className="news-summary-card"><span>Unread articles</span><strong>{unread.toLocaleString()}</strong></div>
      <div className="news-summary-card"><span>Configured sources</span><strong>{sources.length.toLocaleString()}</strong></div>
      <div className="news-summary-card"><span>Articles linked to tracked CVEs</span><strong>{Number(intelligence.correlatedArticles).toLocaleString()}</strong></div>
      <div className="news-summary-card"><span>Known-exploited coverage</span><strong>{Number(intelligence.articlesWithKnownExploits).toLocaleString()}</strong></div>
    </div>
    <section className="news-filter-card">
      <label>Search articles<input value={search} onChange={e => { setSearch(e.target.value); setPage(1); }} placeholder="Search title, summary or CVE…" /></label>
      <label>Source<select value={source} onChange={e => { setSource(e.target.value); setPage(1); }}><option value="">All sources</option>{sources.map(name => <option key={name} value={name}>{name}</option>)}</select></label>
      <label>Published<select value={days} onChange={e => { setDays(e.target.value); setPage(1); }}><option value="1">Last 24 hours</option><option value="7">Last 7 days</option><option value="30">Last 30 days</option><option value="90">Last 90 days</option><option value="0">All retained</option></select></label>
      <label>Correlated severity<select value={severity} onChange={e => { setSeverity(e.target.value); setPage(1); }}><option value="">Any severity</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select></label>
      <label className="news-filter-toggle"><input type="checkbox" checked={correlatedOnly} onChange={e => { setCorrelatedOnly(e.target.checked); setPage(1); }} /> Tracked CVEs only</label>
      <label className="news-filter-toggle"><input type="checkbox" checked={exploitedOnly} onChange={e => { setExploitedOnly(e.target.checked); setPage(1); }} /> Known exploited only</label>
    </section>
    <ModuleError error={error} retry={load} />
    {loading ? <div className="news-empty">Loading latest threat intelligence…</div> : items.length ? <div className="news-article-list">
      {items.map(item => <article className={"news-article-card" + (item.isRead ? " is-read" : "")} key={item.id}>
        <div className="news-article-meta"><span>{item.source}</span><time>{dateLabel(item.publishedAt || item.updatedAt)}</time>{!item.isRead && <span className="news-unread-pill">New</span>}</div>
        <h2>{item.title}</h2>
        {item.summary && <p>{item.summary}</p>}
        {(item.correlatedCveCount > 0 || item.knownExploited) && <div className="news-correlation-summary"><strong>{item.correlatedCveCount || 0} tracked CVEs matched</strong><span>{item.matchedAdvisoryCount || 0} advisories · {item.matchedFindingCount || 0} findings</span>{item.knownExploited && <span className="news-unread-pill">Known exploited</span>}</div>}
        {Array.isArray(item.correlations) && item.correlations.length > 0 && <div className="news-correlation-list">{item.correlations.map(match => <span key={match.cve}>{match.cve}{match.severity ? " · " + match.severity : ""}{match.cvss !== null ? " · CVSS " + match.cvss : ""}{match.epss !== null ? " · EPSS " + match.epss : ""}</span>)}</div>}
        <div className="news-article-footer">
          <div className="news-cve-list">{(item.cves || []).map(cve => <a key={cve} href={"https://www.cve.org/CVERecord?id=" + encodeURIComponent(cve)} target="_blank" rel="noreferrer">{cve}</a>)}</div>
          <div className="news-article-actions"><button className="secondary-button" type="button" onClick={() => markRead(item)} disabled={item.isRead}>{item.isRead ? "Read" : "Mark as read"}</button><a className="primary-button" href={item.url} target="_blank" rel="noopener noreferrer" onClick={() => markRead(item)}>Read article ↗</a></div>
        </div>
      </article>)}
    </div> : <div className="news-empty">No articles found for these filters. Check that RSS sources are enabled and run a threat feed refresh.</div>}
    <div className="news-pagination"><span>Page {page} · {total.toLocaleString()} articles</span><div><button className="secondary-button" type="button" disabled={page <= 1} onClick={() => setPage(value => value - 1)}>Previous</button><button className="secondary-button" type="button" disabled={page * 25 >= total} onClick={() => setPage(value => value + 1)}>Next</button></div></div>
  </section>;
}


function ImpactResultsPage({ user }) {
  const PAGE_SIZES = [10, 25, 50, 100, 200];
  const [result, setResult] = useState({ items: [], total: 0, page: 1, pageSize: 50 });
  const [search, setSearch] = useState("");
  const [query, setQuery] = useState("");
  const [verdict, setVerdict] = useState("");
  const [teamId, setTeamId] = useState("");
  const [dateFrom, setDateFrom] = useState("");
  const [dateTo, setDateTo] = useState("");
  const [sortValue, setSortValue] = useState("assignment_priority-desc");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(() => {
    const saved = Number(window.localStorage.getItem("tas_page_size"));
    return PAGE_SIZES.includes(saved) ? saved : 50;
  });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const [busyRowId, setBusyRowId] = useState("");
  const [drafts, setDrafts] = useState({});
  const [teams, setTeams] = useState([]);
  const [assignees, setAssignees] = useState([]);
  const [selectedFinding, setSelectedFinding] = useState(null);
  const [historyItems, setHistoryItems] = useState([]);
  const [historyBusy, setHistoryBusy] = useState(false);
  const [historyError, setHistoryError] = useState("");
  const [refreshKey, setRefreshKey] = useState(0);
  const [showIndividualFindings, setShowIndividualFindings] = useState(false);
  const [showHistoricalFindings, setShowHistoricalFindings] = useState(false);
  const requestSequence = useRef(0);
  const writable = canEdit(user);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setPage(1);
      setQuery(search.trim());
    }, 250);
    return () => window.clearTimeout(timer);
  }, [search]);

  useEffect(() => {
    let cancelled = false;
    Promise.allSettled([api("/api/teams"), api("/api/assignees")]).then(values => {
      if (cancelled) return;
      if (values[0].status === "fulfilled") setTeams(values[0].value?.teams || []);
      if (values[1].status === "fulfilled") setAssignees(values[1].value?.users || []);
    });
    return () => { cancelled = true; };
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    const requestId = ++requestSequence.current;
    const parts = sortValue.split("-");
    const qs = queryString({ q: query, verdict, teamId, dateFrom, dateTo, page, pageSize, sort: parts[0], direction: parts[1], view: showIndividualFindings ? 'individual' : 'component', includeHistory: showHistoricalFindings ? 'true' : 'false' });
    setLoading(true);
    setError("");

    async function load() {
      try {
        const response = await api("/api/impact-results?" + qs, { signal: controller.signal });
        if (controller.signal.aborted || requestId !== requestSequence.current) return;
        const items = Array.isArray(response?.items) ? response.items.map(row => ({ ...row, status: ["Patched", "Validation Pending"].includes(row.status) ? "Patch Applied" : row.status })) : [];
        const total = Number.isFinite(Number(response?.total)) ? Number(response.total) : items.length;
        setResult({ ...response, items, total, page: Number(response?.page) || page, pageSize: Number(response?.pageSize) || pageSize });
        setDrafts(current => {
          const next = { ...current };
          for (const row of items) {
            if (!next[row.id]) next[row.id] = {
              status: row.status === "Patched" ? "Patch Applied" : row.status || "Open",
              patchedVersion: row.patchedVersion || "",
              notes: row.notes || ""
            };
          }
          return next;
        });
      } catch (requestError) {
        if (!controller.signal.aborted && requestError?.name !== "AbortError" && requestId === requestSequence.current) {
          setError(shortError(requestError));
        }
      } finally {
        if (!controller.signal.aborted && requestId === requestSequence.current) setLoading(false);
      }
    }
    load();
    return () => controller.abort();
  }, [query, verdict, teamId, dateFrom, dateTo, sortValue, page, pageSize, refreshKey, showIndividualFindings, showHistoricalFindings]);

  function updateDraft(row, field, value) {
    setDrafts(current => ({
      ...current,
      [row.id]: {
        status: row.status || "Open",
        patchedVersion: row.patchedVersion || "",
        notes: row.notes || "",
        ...(current[row.id] || {}),
        [field]: value
      }
    }));
  }

  async function saveRow(row) {
    const draft = drafts[row.id] || { status: row.status || "Open", patchedVersion: row.patchedVersion || "", notes: row.notes || "" };
    if (["Patch Applied"].includes(draft.status) && !String(draft.patchedVersion || "").trim()) {
      setError("Enter the patched version before submitting this remediation status.");
      return;
    }
    const cycleFindingIds = row.isComponentView && row.remediationCycleId && Array.isArray(row.activeCycleFindingIds)
      ? [...new Set(row.activeCycleFindingIds.map(String).filter(Boolean))]
      : [];
    const targetIds = cycleFindingIds.length ? cycleFindingIds : [String(row.statusFindingId || row.id)];
    setBusyRowId(row.id);
    setError("");
    setNotice("");
    try {
      const failures = [];
      for (const findingId of targetIds) {
        try {
          await api("/api/result", { method: "POST", body: {
            id: findingId, status: draft.status, notes: draft.notes, patchedVersion: draft.patchedVersion
          }});
        } catch (requestError) {
          failures.push({ id: findingId, message: shortError(requestError) });
        }
      }
      setDrafts(current => { const next = { ...current }; delete next[row.id]; return next; });
      setRefreshKey(value => value + 1);
      if (failures.length) {
        setError(targetIds.length === 1
          ? failures[0].message
          : failures.length + " of " + targetIds.length + " CVEs could not be updated. Successful CVE updates were saved; unresolved CVEs remain open. " + failures.map(item => item.message).slice(0, 2).join(" "));
        setNotice((targetIds.length - failures.length) + " of " + targetIds.length + " CVEs updated in remediation cycle " + (row.remediationCycleId || "") + ".");
      } else {
        setNotice(targetIds.length > 1
          ? "Component remediation cycle updated: " + targetIds.length + " linked CVEs processed. Each CVE retains independent patch verification and audit history."
          : "Finding updated. Remediation history and the dashboard have been refreshed.");
      }
    } catch (requestError) { setError(shortError(requestError)); }
    finally { setBusyRowId(""); }
  }

  async function markDiscoveryReviewed(finding) {
    if (!finding?.id || finding.discoveryReviewStatus !== "New") return;
    setBusyRowId("discovery:" + finding.id);
    setError("");
    setNotice("");
    try {
      await api("/api/impact-discovery/review", { method: "POST", body: { id: finding.id } });
      setNotice((finding.cve || finding.advisoryId || "New CVE") + " marked as reviewed.");
      setRefreshKey(value => value + 1);
    } catch (requestError) {
      setError(shortError(requestError));
    } finally {
      setBusyRowId("");
    }
  }

  async function exportResults() {
    setError("");
    try {
      const response = await fetch("/api/export-results", {
        headers: { authorization: "Bearer " + window.localStorage.getItem("tas_token") },
        credentials: "same-origin"
      });
      if (!response.ok) {
        let message = "Could not export the Impact Results CSV.";
        try { message = (await response.json()).error || message; } catch { /* non-JSON response */ }
        throw new Error(message);
      }
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = "threat-advisory-impact-report.csv";
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (requestError) { setError(shortError(requestError)); }
  }

  async function runImpactScan() {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await api("/api/scan", { method: "POST", body: {} });
      setPage(1);
      setNotice("Impact scan completed. Latest findings have been refreshed.");
      setRefreshKey(value => value + 1);
    } catch (requestError) { setError(shortError(requestError)); }
    finally { setBusy(false); }
  }

  async function showDetails(row) {
    setSelectedFinding(row);
    setHistoryItems([]);
    setHistoryError("");
    setHistoryBusy(true);
    try {
      const response = await api("/api/remediation/history?resultId=" + encodeURIComponent(row.id));
      setHistoryItems(Array.isArray(response?.items) ? response.items : []);
    } catch (requestError) { setHistoryError(shortError(requestError)); }
    finally { setHistoryBusy(false); }
  }

  function teamLabel(row) {
    return teams.find(team => String(team.id) === String(row.teamId || ""))?.name || row.teamName || row.teamId || "Unassigned";
  }
  function assigneeLabel(row) {
    const owner = assignees.find(item => String(item.id) === String(row.assignedTo || ""));
    return owner?.displayName || owner?.username || row.assignedUser || row.assignedTo || "Unassigned";
  }
  function percentLabel(value) {
    if (value === undefined || value === null || value === "") return "—";
    const number = Number(value);
    return Number.isFinite(number) ? (number * 100).toFixed(2) + "%" : String(value);
  }
  function kevLabel(value) {
    const normalized = String(value ?? "").toLowerCase();
    return value === true || ["yes", "true", "listed"].includes(normalized) ? "Yes" : "No";
  }
  function vulnerabilitySourceUrl(row) {
    const candidates = [row?.url, ...(Array.isArray(row?.references) ? row.references.map(reference => reference?.url) : [])];
    const sourceUrl = candidates.find(value => typeof value === "string" && /^https?:\/\//i.test(value));
    if (sourceUrl) return sourceUrl;
    const cve = String(row?.cve || row?.advisoryId || "").trim();
    return /^CVE-\d{4}-\d{4,}$/i.test(cve) ? "https://www.cve.org/CVERecord?id=" + encodeURIComponent(cve) : "";
  }
  function findingDraft(row) {
    return drafts[row.id] || { status: row.status || "Open", patchedVersion: row.patchedVersion || "", notes: row.notes || "" };
  }

  const componentGroups = groupFindingsByComponent(result.items);
  const displayedFindings = showIndividualFindings ? result.items : componentGroups.map(group => ({
    ...group.latest,
    // A grouped row summarizes all CVEs; it must never borrow one CVE's status
    // and expose it as the editable remediation state for the whole component.
    status: group.latest?.status || "Open",
    componentSummary: group.remediationSummary,
    isComponentGroup: group.cveCount > 1,
    primaryRemediationCve: group.latest?.cve || group.latest?.advisoryId || "",
    assignmentPriority: group.latest?.remediationAssignmentPriority || "No Active Assignment",
    remediationCycleId: group.latest?.remediationCycleId || "",
    remediationCycleStatus: group.latest?.remediationCycleStatus || "No Active Cycle",
    isPrimaryRemediationAssignment: group.latest?.isPrimaryRemediationAssignment === true,
    isComponentView: true,
    patchedVersion: group.latest?.patchedVersion || "",
    notes: group.latest?.notes || "",
    remediationUpdatedAt: group.latest?.remediationUpdatedAt || group.latest?.updatedAt || group.latest?.identifiedAt || "",
    statusFindingId: group.latest?.id || ""
  }));
  const totalComponentsOnPage = componentGroups.length;
  const total = Number(result.total) || 0;
  const totalFindings = Number(result.totalFindings) || total;
  const pageCount = Math.max(1, Math.ceil(total / pageSize));
  const from = total ? (page - 1) * pageSize + 1 : 0;
  const to = Math.min(page * pageSize, total);

  return (
    <section className="impact-results-page">
      <PageHeading eyebrow="VULNERABILITY MATCHING" title="Impact Results"
        description="Review component matches, prioritise CVEs and track remediation status. Updates are reflected in the dashboard and remediation history."
        actions={<>
          <button type="button" className="secondary-button" onClick={exportResults}>Export CSV report</button>
          {writable && <button type="button" className="primary-button" onClick={runImpactScan} disabled={busy}>{busy ? "Scanning…" : "Re-scan inventory"}</button>}
        </>}
      />
      <ModuleError error={error} retry={() => setRefreshKey(value => value + 1)} />
      {notice && <div className="success-notice">{notice}<button type="button" onClick={() => setNotice("")}>Dismiss</button></div>}

      <div className="impact-results-toolbar content-card">
        <div className="impact-results-toolbar-title">
          <div><h2>Impact findings</h2><p>{showIndividualFindings ? total.toLocaleString() + " CVE findings" : total.toLocaleString() + " components · " + totalFindings.toLocaleString() + " CVE findings"} · latest applicable CVE assigned per component and deployment track</p></div>
          <span className="impact-results-count">{total.toLocaleString()} findings · {totalComponentsOnPage} components on this page</span>
        </div>
        <div className="impact-results-filters">
          <label className="impact-search-field"><span>Search</span>
            <input value={search} onChange={event => setSearch(event.target.value)} placeholder="Search CVE, product or component…" />
          </label>
          <label><span>Verdict</span>
            <select value={verdict} onChange={event => { setPage(1); setVerdict(event.target.value); }}>
              <option value="">All verdicts</option><option>IMPACTED</option><option>LIKELY IMPACTED</option>
              <option>VERIFY MATCH</option><option>NOT AFFECTED</option><option>NOT IMPACTED</option>
              <option>NO PRODUCT USES THIS COMPONENT</option>
            </select>
          </label>
          <label><span>Team</span>
            <select value={teamId} onChange={event => { setPage(1); setTeamId(event.target.value); }}>
              <option value="">All teams</option>{teams.map(team => <option value={team.id} key={team.id}>{team.name}</option>)}
            </select>
          </label>
          <label><span>Reported from</span><input type="date" value={dateFrom} max={dateTo || undefined} onChange={event => { setPage(1); setDateFrom(event.target.value); }} /></label>
          <label><span>Reported to</span><input type="date" value={dateTo} min={dateFrom || undefined} onChange={event => { setPage(1); setDateTo(event.target.value); }} /></label>
          <label><span>Sort by</span>
            <select value={sortValue} onChange={event => { setPage(1); setSortValue(event.target.value); }}>
              <option value="assignment_priority-desc">Primary Critical CVE first</option><option value="updated_at-desc">Recently updated</option><option value="published_date-desc">Reported date: Newest first</option><option value="published_date-asc">Reported date: Oldest first</option>
              <option value="status-asc">Action status: A to Z</option><option value="status-desc">Action status: Z to A</option>
              <option value="epss-desc">EPSS: High to low</option><option value="epss-asc">EPSS: Low to high</option>
              <option value="cvss-desc">CVSS: High to low</option><option value="cvss-asc">CVSS: Low to high</option>
            </select>
          </label>
          <label><span>Rows per page</span>
            <select value={pageSize} onChange={event => {
              const next = Number(event.target.value);
              if (PAGE_SIZES.includes(next)) {
                window.localStorage.setItem("tas_page_size", String(next));
                setPageSize(next); setPage(1);
              }
            }}>{PAGE_SIZES.map(size => <option value={size} key={size}>{size}</option>)}</select>
          </label>
        </div>
      </div>

      <Card title="Findings register" description={loading ? "Retrieving the latest team-scoped findings…" : (showIndividualFindings ? "Showing individual CVE findings " : "Showing component remediation assignments ") + from.toLocaleString() + "–" + to.toLocaleString() + " of " + total.toLocaleString() + (showIndividualFindings ? " findings" : " components")}>
        <div className="impact-grouping-toggle"><span>{showIndividualFindings ? "Individual CVE view" : "Component view"}</span><div className="heading-actions"><button type="button" className="secondary-button" onClick={() => setShowHistoricalFindings(value => !value)}>{showHistoricalFindings ? "Hide historical findings" : "Show historical findings"}</button><button type="button" className="secondary-button" onClick={() => setShowIndividualFindings(value => !value)}>{showIndividualFindings ? "Group by component" : "Show individual CVEs"}</button></div></div>
        {loading ? <ModuleLoading label="Loading Impact Results…" /> : result.items.length ? (
          <div className="table-scroll impact-results-table-scroll">
            <table className="impact-results-table">
              <thead><tr>
                <th>CVE</th><th>Reported date</th><th>Source</th><th>Component</th><th>Product</th>
                <th>CVSS</th><th>EPSS</th><th>EPSS percentile</th><th>CISA KEV</th><th>Priority</th><th>Assignment priority</th>
                <th>Matched item</th><th>Version check</th><th>Verdict</th><th>Details</th>
                <th>Assigned team</th><th>Assigned SPOC / assignee</th><th>Patch verification</th>
                <th>Patched version</th><th>Action status</th><th>Comment / update</th><th>Save</th>
              </tr></thead>
              <tbody>{displayedFindings.map(row => {
                const draft = findingDraft(row);
                const availableStatuses = [...new Set([...RESULT_STATUSES, ...(row.status ? [row.status] : [])])];
                return (
                  <tr key={row.id}>
                    <td>{vulnerabilitySourceUrl(row) ? <a className="cve-cell" href={vulnerabilitySourceUrl(row)} target="_blank" rel="noopener noreferrer" title="Open the source vulnerability record">{row.cve || row.advisoryId || "—"}</a> : <strong className="cve-cell">{row.cve || row.advisoryId || "—"}</strong>}</td>
                    <td>{row.publishedDate ? dateLabel(row.publishedDate).split(",")[0] : "—"}</td>
                    <td>{row.source || "—"}</td><td>{row.component || "—"}{!showIndividualFindings && (componentGroups.find(group => group.latest.id === row.id)?.cveCount > 1 || row.discoveryReviewStatus === "New") && <details className="component-cve-expander"><summary>{componentGroups.find(group => group.latest.id === row.id)?.cveCount || 1} CVEs in this component · {(componentGroups.find(group => group.latest.id === row.id)?.rows || []).filter(item => item.discoveryReviewStatus === "New").length + (row.componentBackgroundFindings || []).filter(item => item.discoveryReviewStatus === "New").length + (row.discoveryReviewStatus === "New" && !(componentGroups.find(group => group.latest.id === row.id)?.rows || []).some(item => item.id === row.id) ? 1 : 0)} new to review</summary><ul>
                      {[...(componentGroups.find(group => group.latest.id === row.id)?.rows || []), ...(row.componentBackgroundFindings || [])].map(item => <li key={item.id}><button type="button" className="text-button" onClick={() => showDetails(item)}>{item.cve || item.advisoryId || "Advisory"}</button>{item.discoveryReviewStatus === "New" && <strong className="status-tag status-warning"> NEW · NOT REVIEWED </strong>}<small>{item.reportedDate || item.publishedDate ? dateLabel(item.reportedDate || item.publishedDate).split(",")[0] : "Date unavailable"} · CVSS {item.cvss ?? "—"} · {item.status || "Open"}{item.isPrimaryRemediationAssignment ? " · Primary remediation" : item.remediationAssignmentPriority ? " · " + item.remediationAssignmentPriority : ""}</small>{item.discoveryReviewStatus === "New" && writable && <button type="button" className="secondary-button" disabled={busyRowId === "discovery:" + item.id} onClick={() => markDiscoveryReviewed(item)}>{busyRowId === "discovery:" + item.id ? "Saving…" : "Mark reviewed"}</button>}</li>)}
                    </ul></details>}</td><td><strong>{row.product || "—"}</strong></td>
                    <td className="numeric-cell">{row.cvss ?? "—"}</td><td className="numeric-cell">{percentLabel(row.epss)}</td>
                    <td className="numeric-cell">{percentLabel(row.epssPercentile)}</td><td><StatusTag value={kevLabel(row.kev)} /></td>
                    <td><StatusTag value={row.priority || "Unrated"} /></td><td><StatusTag value={row.remediationAssignmentPriority || row.assignmentPriority || "Standard"} /></td><td>{row.matched || "—"}</td>
                    <td className="impact-version-check">{row.versionCheck || "—"}</td><td><StatusTag value={row.verdict || "Unknown"} /></td>
                    <td><button type="button" className="text-button" onClick={() => showDetails(row)}>View details</button></td>
                    <td>{teamLabel(row)}</td><td>{assigneeLabel(row)}</td>
                    <td><div>{row.patchVerificationStatus || "Not submitted"}</div><small className="impact-vendor-fixed">Vendor fixed: {row.fixed || "Unknown"}</small></td>
                    <td><input className="impact-inline-input" aria-label={"Patched version for primary CVE " + (row.cve || row.id)} disabled={!writable || (row.isComponentView && !row.isPrimaryRemediationAssignment)} value={draft.patchedVersion} onChange={event => updateDraft(row, "patchedVersion", event.target.value)} placeholder="Patched version" /></td>
                    <td>{row.isComponentGroup ? <div><StatusTag value={row.componentSummary.status} /><small className="component-remediation-breakdown">{row.componentSummary.summaryText}</small><small className="component-remediation-breakdown">Primary: {row.primaryRemediationCve || "No active CVE"} · {row.assignmentPriority}</small><small className="component-remediation-breakdown">Cycle: {row.remediationCycleId || "Not started"} · {row.remediationCycleStatus || "No Active Cycle"} · {(row.activeCycleFindingIds || []).length} active CVE(s)</small><select className="impact-inline-select" aria-label={"Primary remediation status for " + (row.primaryRemediationCve || row.id)} disabled={!writable || !row.isPrimaryRemediationAssignment || !row.primaryRemediationCve} value={draft.status} onChange={event => updateDraft(row, "status", event.target.value)}>
                      {availableStatuses.map(status => <option key={status} value={status} disabled={status === "Verified Patched"}>{status}</option>)}
                    </select></div> : <select className="impact-inline-select" aria-label={"Remediation status for " + (row.cve || row.id)} disabled={!writable || (row.isComponentView && !row.isPrimaryRemediationAssignment)} value={draft.status} onChange={event => updateDraft(row, "status", event.target.value)}>
                      {availableStatuses.map(status => <option key={status} value={status} disabled={status === "Verified Patched"}>{status}</option>)}
                    </select>}</td>
                    <td><input className="impact-inline-input impact-notes-input" aria-label={"Remediation comment for " + (row.cve || row.id)} disabled={!writable} value={draft.notes} onChange={event => updateDraft(row, "notes", event.target.value)} placeholder="Add comment / progress" /></td>
                    <td>{writable ? <button type="button" className="primary-button impact-save-button" disabled={busyRowId === row.id || (row.isComponentView && !row.isPrimaryRemediationAssignment)} onClick={() => saveRow(row)}>{busyRowId === row.id ? "Saving…" : "Update primary"}</button> : <span className="read-only-label">Read only</span>}</td>
                  </tr>
                );
              })}</tbody>
            </table>
          </div>
        ) : <EmptyRows>{query || verdict || teamId || dateFrom || dateTo ? "No impact results match the selected filters." : "No impact results are available yet. Add product components to the inventory and run an impact scan."}</EmptyRows>}
        <div className="pagination-row impact-pagination">
          <span>Showing {from.toLocaleString()}–{to.toLocaleString()} of {total.toLocaleString()} {showIndividualFindings ? "findings" : "components"} · {pageSize} per page</span>
          <div><button type="button" className="secondary-button" disabled={page <= 1 || loading} onClick={() => setPage(value => Math.max(1, value - 1))}>Previous</button>
            <span className="impact-page-number">Page {page} of {pageCount}</span>
            <button type="button" className="secondary-button" disabled={page >= pageCount || loading} onClick={() => setPage(value => Math.min(pageCount, value + 1))}>Next</button>
          </div>
        </div>
      </Card>

      {selectedFinding && (
        <div className="impact-detail-backdrop" role="presentation" onMouseDown={event => { if (event.target === event.currentTarget) setSelectedFinding(null); }}>
          <section className="impact-detail-dialog" role="dialog" aria-modal="true" aria-labelledby="impact-detail-title">
            <div className="impact-detail-heading">
              <div><span className="eyebrow">VULNERABILITY RECORD</span><h2 id="impact-detail-title">{selectedFinding.cve || selectedFinding.advisoryId || "Finding details"}</h2><p>{selectedFinding.product || "—"} · {selectedFinding.component || "—"}</p></div>
              <button type="button" className="secondary-button" onClick={() => setSelectedFinding(null)}>Close</button>
            </div>
            <div className="impact-detail-grid">
              <div><span>Reported date / source</span><strong>{selectedFinding.publishedDate ? dateLabel(selectedFinding.publishedDate) : "Not available"} · {selectedFinding.source || "Unknown source"}</strong></div>
              <div><span>Severity / CVSS</span><strong>{selectedFinding.severity || "Not available"} / {selectedFinding.cvss ?? "Not available"}</strong></div>
              <div><span>Inventory version</span><strong>{selectedFinding.version || "Not provided"}</strong></div>
              <div><span>Team-reported patched version</span><strong>{selectedFinding.patchedVersion || "Not reported"}</strong></div>
              <div><span>Patch verification</span><strong>{selectedFinding.patchVerificationStatus || selectedFinding.status || "Not submitted"}</strong></div>
              <div><span>Affected versions</span><strong>{selectedFinding.affected || "Not available"}</strong></div>
              <div><span>Fixed version</span><strong>{selectedFinding.fixed || "Not available"}</strong></div>
              <div><span>Exploitation status</span><strong>{kevLabel(selectedFinding.kev) === "Yes" ? "Listed in CISA KEV" : "No KEV listing recorded"}</strong></div>
              <div><span>EPSS / percentile</span><strong>{percentLabel(selectedFinding.epss)} / {percentLabel(selectedFinding.epssPercentile)}</strong></div>
              <div><span>Assigned team / owner</span><strong>{teamLabel(selectedFinding)} · {assigneeLabel(selectedFinding)}</strong></div>
              <div className="impact-detail-wide"><span>Vulnerability description</span><p>{selectedFinding.description || "Description not available in source record."}</p></div>
              <div className="impact-detail-wide"><span>Source and vendor references</span>
                <p>{/^https?:\/\//i.test(selectedFinding.url || "") ? <a href={selectedFinding.url} target="_blank" rel="noopener noreferrer">Open primary vulnerability record ↗</a> : "No primary reference URL supplied."}</p>
                {(Array.isArray(selectedFinding.references) ? selectedFinding.references : []).filter(reference => /^https?:\/\//i.test(reference?.url || "")).map((reference, index) => <p key={reference.url + index}><a href={reference.url} target="_blank" rel="noopener noreferrer">{reference.name || reference.url} ↗</a>{Array.isArray(reference.tags) && reference.tags.length ? " · " + reference.tags.join(", ") : ""}</p>)}
              </div>
              <div className="impact-detail-wide"><span>Latest scan assessment</span><p>{selectedFinding.versionCheck || "—"}</p><StatusTag value={selectedFinding.verdict || "Unknown"} /></div>
              <div className="impact-detail-wide"><span>Remediation audit trail</span>
                {historyBusy ? <ModuleLoading label="Loading remediation history…" /> : historyError ? <div className="error-banner" role="alert">{historyError}</div> : historyItems.length ? <div className="impact-history-list">
                  {historyItems.map((item, index) => <article key={item.id || index}>
                    <div className="impact-history-top"><strong>{item.event || item.action || "Remediation update"}</strong><time>{item.changedAt ? dateLabel(item.changedAt) : "Time not recorded"}</time></div>
                    <p><b>Status:</b> {item.previousStatus || item.status ? (item.previousStatus ? item.previousStatus + " → " : "") + (item.status || "Updated") : "Not recorded for this event"}</p>
                    {(item.previousVersion !== undefined || item.newVersion !== undefined) && <p><b>Inventory version:</b> {item.previousVersion || "Not recorded"} → {item.newVersion || "Not recorded"}</p>}
                    {(item.previousAssignee !== undefined || item.newAssignee !== undefined) && <p><b>Assignee:</b> {item.previousAssignee || "Unassigned"} → {item.newAssignee || "Unassigned"}</p>}
                    {item.patchedVersion && <p><b>Patched version:</b> {item.patchedVersion}</p>}
                    <p><b>Updated by:</b> {item.changedBy || "System"}{item.teamName ? " · " + item.teamName : ""}</p>
                    {(item.comment || item.reason) && <p>{item.comment || item.reason}</p>}
                  </article>)}
                </div> : <p>No remediation history has been recorded for this finding yet.</p>}
              </div>
            </div>
          </section>
        </div>
      )}
    </section>
  );
}

function RemediationPage({ user, section = "remediation" }) {
  const admin = elevated(user);
  const writable = canEdit(user);
  const [findings, setFindings] = useState([]);
  const [notifications, setNotifications] = useState([]);
  const [emailSettings, setEmailSettings] = useState(null);
  const [smtpConfigured, setSmtpConfigured] = useState(false);
  const [teams, setTeams] = useState([]);
  const [users, setUsers] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [historyFor, setHistoryFor] = useState(null);
  const [historyItems, setHistoryItems] = useState([]);
  const [historyBusy, setHistoryBusy] = useState(false);
  const historyRequestSequence = useRef(0);
  const [reminder, setReminder] = useState({ userId: "", teamId: "", subject: "Reminder from Threavise", message: "" });
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setLoading(true); setError("");
    try {
      const requests = [
        api("/api/impact-results?page=1&pageSize=50&sort=updated_at&direction=desc"),
        api("/api/notifications")
      ];
      if (admin) requests.push(api("/api/admin/impact-email-settings"), api("/api/teams"), api("/api/assignees"));
      const values = await Promise.all(requests);
      setFindings(values[0]?.items || []); setNotifications(values[1]?.notifications || []);
      if (admin) {
        setEmailSettings(values[2]?.settings || { enabled: false });
        setSmtpConfigured(!!values[2]?.smtpConfigured);
        setTeams(values[3]?.teams || []); setUsers(values[4]?.users || []);
      }
    } catch (requestError) { setError(shortError(requestError)); }
    finally { setLoading(false); }
  }, [admin]);
  useEffect(() => { load(); }, [load]);

  async function showHistory(row) {
    const requestId = ++historyRequestSequence.current;
    setHistoryFor(row); setHistoryItems([]); setHistoryBusy(true); setError("");
    try {
      const result = await api("/api/remediation/history?resultId=" + encodeURIComponent(row.id));
      if (requestId === historyRequestSequence.current) setHistoryItems(result.items || []);
    } catch (requestError) {
      if (requestId === historyRequestSequence.current) setError(shortError(requestError));
    } finally {
      if (requestId === historyRequestSequence.current) setHistoryBusy(false);
    }
  }
  function closeHistory() {
    historyRequestSequence.current += 1;
    setHistoryFor(null); setHistoryItems([]); setHistoryBusy(false);
  }

  async function toggleEmail(enabled) {
    setBusy(true); setError("");
    try {
      const result = await api("/api/admin/impact-email-settings", { method: "POST", body: { enabled } });
      setEmailSettings(result.settings); setNotice("Impact email notifications " + (enabled ? "enabled." : "disabled.") );
    } catch (requestError) { setError(shortError(requestError)); }
    finally { setBusy(false); }
  }
  async function sendReminder(event) {
    event.preventDefault(); setBusy(true); setError("");
    try {
      const result = await api("/api/admin/impact-reminder", { method: "POST", body: reminder });
      setNotice("Reminder queued for " + result.recipients + " recipient(s)."); setReminder(value => ({ ...value, message: "" }));
    } catch (requestError) { setError(shortError(requestError)); }
    finally { setBusy(false); }
  }

  return (
    <section>
      <PageHeading eyebrow={section === "notifications" ? "COMMUNICATIONS" : "OWNERSHIP AND FIX VALIDATION"} title={section === "notifications" ? "Notifications & Reminders" : "Remediation"} description={section === "notifications" ? "Control affected-component email notifications, send manual reminders, and review your assigned findings." : "Track acknowledgements, patch submissions, verification, and the complete remediation audit history."} />
      <ModuleError error={error} retry={load} />
      {notice && <div className="success-notice">{notice}<button type="button" onClick={() => setNotice("")}>Dismiss</button></div>}
      {admin && section !== "remediation" && <Card title="Notifications and reminders" description="A single control for automatic affected-component emails and Admin-sent reminders. Disabling notifications blocks pending affected-component emails.">
        <div className="settings-line"><div><strong>Impact email notifications</strong><p>{smtpConfigured ? "SMTP is configured." : "SMTP is not configured; emails cannot be delivered until it is configured."}</p></div><label className="toggle-label"><input type="checkbox" checked={!!emailSettings?.enabled} disabled={busy || !emailSettings} onChange={e => toggleEmail(e.target.checked)} /> {emailSettings?.enabled ? "Enabled" : "Disabled"}</label></div>
        <div className="subtle-note">Automatic affected-component emails are controlled by this setting. Manual reminders are queued through the existing backend and require notifications to be enabled.</div>
        <form className="module-form reminder-form" onSubmit={sendReminder}>
          <Field label="Reminder recipient"><select value={reminder.userId} onChange={e => setReminder({ ...reminder, userId: e.target.value, teamId: "" })}><option value="">Select individual user</option>{users.map(item => <option value={item.id} key={item.id}>{item.displayName || item.username}</option>)}</select></Field>
          <Field label="Or team"><select value={reminder.teamId} onChange={e => setReminder({ ...reminder, teamId: e.target.value, userId: "" })}><option value="">Select team</option>{teams.map(team => <option value={team.id} key={team.id}>{team.name}</option>)}</select></Field>
          <Field label="Subject"><input value={reminder.subject} onChange={e => setReminder({ ...reminder, subject: e.target.value })} /></Field>
          <Field label="Message" wide><textarea required rows="3" value={reminder.message} onChange={e => setReminder({ ...reminder, message: e.target.value })} /></Field>
          <div className="field-wide"><button className="primary-button" type="submit" disabled={busy || !emailSettings?.enabled}>Queue reminder</button></div>
        </form>
      </Card>}
      {section !== "remediation" && <Card title="My assigned notifications" description="Active impacted findings assigned to your user or team.">
        {loading ? <ModuleLoading /> : <DataTable columns={[
          { key: "cve", label: "CVE" },
          { key: "component", label: "Component" },
          { key: "product", label: "Product" },
          { key: "severity", label: "Severity" },
          { key: "verdict", label: "Verdict", render: row => <StatusTag value={row.verdict} /> },
          { key: "status", label: "Status", render: row => <StatusTag value={row.status} /> },
          { key: "assignedAt", label: "Assigned", render: row => dateLabel(row.assignedAt) }
        ]} rows={notifications} empty="No active advisories are currently assigned to you." />}
      </Card>}
      {section !== "notifications" && <Card title="Latest remediation findings" description="Latest page of affected and review-required components. Update status and record the patched version from Impact Results.">
        {loading ? <ModuleLoading /> : <DataTable columns={[
          { key: "cve", label: "CVE" },
          { key: "product", label: "Product / component", render: row => <>{row.product || "—"}<div className="table-sub">{row.component || row.matched || "—"}</div></> },
          { key: "verdict", label: "Verdict", render: row => <StatusTag value={row.verdict} /> },
          { key: "status", label: "Status", render: row => <StatusTag value={row.status || "Open"} /> },
          { key: "patchVerificationStatus", label: "Patch verification", render: row => row.patchVerificationStatus || "Not submitted" },
          { key: "history", label: "Audit history", render: row => <button type="button" className="text-button" onClick={() => showHistory(row)}>View history</button> }
        ]} rows={findings} empty="No findings currently require remediation." />}
      </Card>}
      {historyFor && <Card title={"Remediation history · " + (historyFor.cve || historyFor.advisoryId || historyFor.id)} description="Recorded ownership, acknowledgement, patch and status changes."
        actions={<button className="secondary-button" type="button" onClick={closeHistory}>Close</button>}>
        <div className="audit-current-status"><span>Current action status</span><StatusTag value={historyFor.status || "Open"} /></div>
        {historyBusy ? <ModuleLoading label="Loading audit history…" /> : historyItems.length ? <div className="audit-timeline">{historyItems.map((item, index) => <article className="audit-timeline-item" key={item.id || index}><div className="audit-timeline-marker" /><div className="audit-timeline-content"><div className="audit-timeline-head"><strong>{item.event || item.action || "Remediation update"}</strong><span>{dateLabel(item.changedAt || item.createdAt)}</span></div><p>{item.previousStatus || item.status ? "Status: " + (item.previousStatus ? item.previousStatus + " → " : "") + (item.status || "Updated") : "Status: Not recorded for this event"}</p>{(item.previousVersion !== undefined || item.newVersion !== undefined) && <p>Inventory version: {item.previousVersion || "—"} → {item.newVersion || "—"}</p>}{item.patchedVersion && <p>Patched version: {item.patchedVersion}</p>}<p>Updated by: {item.changedBy || "System"}{item.teamName ? " · " + item.teamName : ""}</p>{(item.comment || item.reason) && <p className="audit-comment">{item.comment || item.reason}</p>}</div></article>)}</div> : <EmptyRows>No audit events have been recorded for this finding.</EmptyRows>}
      </Card>}
      {!writable && <div className="subtle-note">Your current role is read-only for remediation updates.</div>}
    </section>
  );
}

function ReportsPage({ user }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [period, setPeriod] = useState("12");
  const [granularity, setGranularity] = useState("monthly");
  const [report, setReport] = useState("posture");
  const [groupBy, setGroupBy] = useState("components");
  const [customFrom, setCustomFrom] = useState(() => {
    const date = new Date(); date.setMonth(date.getMonth() - 11, 1); return dateInput(date);
  });
  const [customTo, setCustomTo] = useState(() => dateInput(new Date()));

  const load = useCallback(async () => {
    setLoading(true); setError("");
    try { setData(await api("/api/reports/generate", { method: "POST", body: {} })); }
    catch (requestError) { setError(shortError(requestError)); }
    finally { setLoading(false); }
  }, []);
  const today = dateInput(new Date());
  const dateRange = (() => {
    if (period === "current-year") return { from: today.slice(0, 4) + "-01-01", to: today };
    if (period === "previous-year") {
      const year = new Date().getFullYear() - 1;
      return { from: year + "-01-01", to: year + "-12-31" };
    }
    if (period === "custom") return { from: customFrom, to: customTo || today };
    const count = Math.max(1, Number(period) || 12);
    const first = new Date(); first.setDate(1); first.setMonth(first.getMonth() - count + 1);
    return { from: dateInput(first), to: today };
  })();
  const validRange = !!dateRange.from && !!dateRange.to && dateRange.from <= dateRange.to;
  const rawRows = (data?.results || []).filter(row => {
    const rawDate = row.publishedDate || row.reportedDate || row.identifiedAt || row.createdAt || row.firstSeenAt;
    const reported = rawDate ? dateInput(new Date(rawDate)) : "";
    return reported && reported >= dateRange.from && reported <= dateRange.to;
  });
  const inventory = [...(data?.inventory || []), ...(data?.onPremInventory || [])];
  const snapshots = (data?.snapshots || []).slice().sort((a, b) => String(a.date).localeCompare(String(b.date)));
  const auditLog = data?.auditLog || [];
  const advisories = data?.advisories || [];
  const teams = data?.teams || [];
  const advisoryFor = row => advisories.find(item => String(item.cve || item.advisoryId || "").toLowerCase() === String(row.cve || row.advisoryId || "").toLowerCase()) || {};
  const severityOf = row => {
    const advisory = advisoryFor(row);
    const severity = String(row.severity || advisory.severity || "").toLowerCase();
    const raw = row.cvss ?? advisory.cvss;
    const score = raw === "" || raw === null || raw === undefined ? NaN : Number(raw);
    if (severity.includes("critical") || score >= 9) return "Critical";
    if (severity.includes("high") || (score >= 7 && score < 9)) return "High";
    if (severity.includes("medium") || (score >= 4 && score < 7)) return "Medium";
    if (severity.includes("low") || (Number.isFinite(score) && score < 4)) return "Low";
    return "Unrated";
  };
  const severityRank = { Critical: 5, High: 4, Medium: 3, Low: 2, Unrated: 1 };
  const componentRows = groupFindingsByComponent(rawRows).map(group => {
    const severityRow = [...group.rows].sort((left, right) => {
      const rankDifference = (severityRank[severityOf(right)] || 0) - (severityRank[severityOf(left)] || 0);
      return rankDifference || (Number(right.cvss) || 0) - (Number(left.cvss) || 0);
    })[0] || group.latest;
    const latestUpdated = group.latestUpdated || group.latest;
    return {
      ...group.latest,
      status: latestUpdated?.status || group.latest?.status || "Open",
      teamId: latestUpdated?.teamId || group.latest?.teamId || "",
      teamName: latestUpdated?.teamName || group.latest?.teamName || "",
      severity: severityOf(severityRow),
      cvss: severityRow?.cvss ?? group.latest?.cvss,
      cveCount: group.cveCount,
      cveList: group.rows.map(item => item.cve || item.advisoryId).filter(Boolean)
    };
  });
  const rows = groupBy === "components" ? componentRows : rawRows;
  const isKev = row => {
    const advisory = advisoryFor(row);
    const value = row.kev ?? row.cisaKev ?? advisory.kev ?? advisory.cisaKev;
    return value === true || ["yes", "true", "1", "listed"].includes(String(value ?? "").toLowerCase());
  };
  const activeStatuses = ["open", "acknowledged", "in progress", "patch applied", "validation pending"];
  const active = rows.filter(row => activeStatuses.includes(String(row.status || "").toLowerCase()));
  const identified = rows.filter(row => String(row.status || "").toLowerCase() !== "verified patched");
  const critical = rows.filter(row => severityOf(row) === "Critical").length;
  const high = rows.filter(row => severityOf(row) === "High").length;
  const kevCount = rows.filter(isKev).length;
  const highEpss = rows.filter(row => {
    const advisory = advisoryFor(row);
    const value = row.epss ?? advisory.epss;
    return value !== undefined && value !== null && value !== "" && Number(value) >= 0.1;
  }).length;
  const findingAge = row => {
    const stamp = Date.parse(row.identifiedAt || row.createdAt || row.firstSeenAt || "");
    return Number.isFinite(stamp) ? Math.max(0, (Date.now() - stamp) / 86400000) : null;
  };
  const agingSummary = [
    ["Over 30 days", rows.filter(row => findingAge(row) > 30).length],
    ["Over 60 days", rows.filter(row => findingAge(row) > 60).length],
    ["Over 90 days", rows.filter(row => findingAge(row) > 90).length],
    ["Age unknown", rows.filter(row => findingAge(row) === null).length]
  ];

  const complete = inventory.filter(row => (row.product || row.productId) && row.component && row.version && row.environment && row.teamId).length;
  const incomplete = inventory.length - complete;
  const completeness = inventory.length ? Math.round(complete / inventory.length * 100) : 0;
  const severityRows = ["Critical", "High", "Medium", "Low", "Unrated"].map(level => [level, rows.filter(row => severityOf(row) === level).length]);
  const countRows = values => {
    const counts = new Map();
    values.forEach(([label, key]) => counts.set(label, (counts.get(label) || 0) + 1));
    return [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 10);
  };
  const teamNameOf = id => {
    const key = String(id || "").trim();
    if (!key) return "";
    const team = teams.find(item => [item.id, item.teamId, item.team_id, item.uuid]
      .some(value => value !== undefined && value !== null && String(value).trim() === key));
    return String(team?.name || team?.displayName || team?.teamName || "").trim();
  };
  const teamCounts = countRows(rows.map(row => {
    return [teamNameOf(row.teamId) || row.teamName || "Unassigned", row.teamId];
  }));
  const productCounts = countRows(rows.map(row => [row.product || "Unspecified product", row.product]));
  const teamReportMap = new Map();
  rows.forEach(row => {
    const id = String(row.teamId || "unassigned");
    const name = teamNameOf(row.teamId) || row.teamName || "Unassigned";
    const item = teamReportMap.get(id) || { teamId: id, team: name, total: 0, open: 0, inProgress: 0, patched: 0, critical: 0, high: 0, products: new Set() };
    item.total++;
    const status = String(row.status || "Open").toLowerCase();
    if (["open", "acknowledged"].includes(status)) item.open++;
    else if (["in progress", "patch applied", "validation pending"].includes(status)) item.inProgress++;
    else if (status === "verified patched") item.patched++;
    if (row.product) item.products.add(String(row.product));
    const severity = severityOf(row);
    if (severity === "Critical") item.critical++;
    else if (severity === "High") item.high++;
    teamReportMap.set(id, item);
  });
  const teamReportRows = [...teamReportMap.values()].map(item => ({ ...item, products: item.products.size }))
    .sort((a, b) => b.total - a.total || a.team.localeCompare(b.team));
  const productNameOf = row => {
    const rawId = row.productId || row.productMasterId || "";
    const rawName = String(row.product || "").trim();
    const product = (data?.products || []).find(item => String(item.id) === String(rawId)) ||
      (rawName ? (data?.products || []).find(item => String(item.name || "").toLowerCase() === rawName.toLowerCase()) : null);
    return product?.name || rawName || (rawId ? "Product " + rawId : "Unassigned product");
  };
  const productRecords = new Map();
  (data?.products || []).forEach(product => {
    const name = product.name || (product.id ? "Product " + product.id : "Unspecified product");
    const owningTeamName = teamNameOf(product.teamId);
    productRecords.set(name, { product: name, affected: 0, pending: 0, inProgress: 0, closed: 0, critical: 0, high: 0, medium: 0, low: 0, teams: new Set(owningTeamName ? [owningTeamName] : []) });
  });
  rows.forEach(row => {
    const name = productNameOf(row);
    if (!productRecords.has(name)) productRecords.set(name, { product: name, affected: 0, pending: 0, inProgress: 0, closed: 0, critical: 0, high: 0, medium: 0, low: 0, teams: new Set() });
    const item = productRecords.get(name);
    const status = String(row.status || "").trim().toLowerCase();
    if (status === "verified patched") item.closed++;
    else if (["open", "acknowledged"].includes(status)) { item.affected++; item.pending++; }
    else if (["in progress", "patch applied", "validation pending"].includes(status)) { item.affected++; item.inProgress++; }
    else return;
    const severity = severityOf(row);
    if (severity === "Critical") item.critical++;
    else if (severity === "High") item.high++;
    else if (severity === "Medium") item.medium++;
    else if (severity === "Low") item.low++;
    if (row.teamId || row.teamName) {
      const resolvedTeamName = teamNameOf(row.teamId) || String(row.teamName || "").trim();
      if (resolvedTeamName) item.teams.add(resolvedTeamName);
      else if (!item.teams.size) item.teams.add("Unassigned");
    }
  });
  const productReportRows = [...productRecords.values()].map(item => ({
    ...item, tracked: item.affected + item.closed, teamNames: [...item.teams].sort().join(", ") || "Unassigned",
    closureRate: item.tracked ? Math.round(item.closed / item.tracked * 100) : 0
  })).sort((a, b) => b.affected - a.affected || a.product.localeCompare(b.product));
  const productTotals = productReportRows.reduce((totals, item) => {
    ["affected", "pending", "inProgress", "closed", "critical", "high", "medium", "low", "tracked"].forEach(key => { totals[key] += item[key]; });
    return totals;
  }, { affected: 0, pending: 0, inProgress: 0, closed: 0, critical: 0, high: 0, medium: 0, low: 0, tracked: 0 });
  const teamInventoryCounts = countRows(inventory.map(row => {
    const team = teams.find(item => String(item.id) === String(row.teamId || ""));
    return [team?.name || "Unassigned", row.teamId];
  }));
  const missingFields = [
    ["Product", inventory.filter(row => !(row.product || row.productId)).length],
    ["Component", inventory.filter(row => !row.component).length],
    ["Version", inventory.filter(row => !row.version).length],
    ["Environment", inventory.filter(row => !row.environment).length],
    ["Team", inventory.filter(row => !row.teamId).length]
  ];
  const duplicateGroups = (() => {
    const groups = new Map();
    inventory.forEach(row => {
      const values = [row.productId || row.product, row.component, row.version, row.environment, row.teamId];
      if (values.some(value => !String(value || "").trim())) return;
      const key = values.map(value => String(value).trim().toLowerCase()).join("|");
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(row);
    });
    return [...groups.values()].filter(group => group.length > 1).slice(0, 20).map(group => ({
      product: group[0].product || group[0].productId,
      component: group[0].component,
      version: group[0].version,
      environment: group[0].environment,
      records: group.length
    }));
  })();
  const nowMs = Date.now();
  const staleInventory = inventory.filter(row => {
    const stamp = Date.parse(row.versionUpdatedAt || row.updatedAt || row.createdAt || "");
    return Number.isFinite(stamp) && nowMs - stamp > 90 * 86400000;
  }).length;
  const inventoryWithoutDate = inventory.filter(row => !Number.isFinite(Date.parse(row.versionUpdatedAt || row.updatedAt || row.createdAt || ""))).length;
  const lifecycleDate = row => {
    const raw = row.endOfLifeDate || row.eolDate || row.endOfSupportDate || row.supportEndDate || row.end_of_life || row.end_of_support;
    const stamp = Date.parse(raw || "");
    return Number.isFinite(stamp) ? stamp : null;
  };
  const lifecycleRows = inventory.map(row => {
    const stamp = lifecycleDate(row);
    const state = stamp === null ? "Unknown" : stamp < Date.parse(dateInput(new Date()) + "T00:00:00") ? "End of support passed" :
      stamp <= Date.now() + 90 * 86400000 ? "Due within 90 days" : "Supported";
    return { product: row.product || row.productId || "—", component: row.component || "—", version: row.version || "—",
      lifecycleDate: stamp === null ? "Not provided" : dateLabel(new Date(stamp).toISOString()), state };
  });
  const lifecycleCounts = {
    expired: lifecycleRows.filter(row => row.state === "End of support passed").length,
    upcoming: lifecycleRows.filter(row => row.state === "Due within 90 days").length,
    supported: lifecycleRows.filter(row => row.state === "Supported").length,
    unknown: lifecycleRows.filter(row => row.state === "Unknown").length
  };
  const missingCpe = inventory.filter(row => !(row.cpe || row.cpes || row.cpeCriteria)).length;
  const missingPurl = inventory.filter(row => !(row.purl || row.packageUrl || row.packageURL)).length;
  const missingIdentifiers = inventory.filter(row => !(row.cpe || row.cpes || row.cpeCriteria) && !(row.purl || row.packageUrl || row.packageURL)).length;
  const missingSpoc = inventory.filter(row => !(row.spocId || row.owner || row.ownerId)).length;
  const internetFacingAssets = inventory.filter(row => row.internetFacing === true || /^(true|yes|1)$/i.test(String(row.internetFacing || ""))).length;
  const criticalInternetFacingAssets = inventory.filter(row => (row.internetFacing === true || /^(true|yes|1)$/i.test(String(row.internetFacing || ""))) && /critical|tier\\s*1/i.test(String(row.assetCriticality || ""))).length;
  const exposureUnknown = inventory.filter(row => row.internetFacing === undefined || row.internetFacing === null || row.internetFacing === "").length;

  const buckets = (() => {
    if (!validRange) return [];
    const from = new Date(dateRange.from + "T00:00:00");
    const to = new Date(dateRange.to + "T23:59:59");
    let cursor = new Date(from.getFullYear(), from.getMonth(), 1);
    const output = [];
    let guard = 0;
    while (cursor <= to && guard++ < 120) {
      let start, end, label, key;
      if (granularity === "yearly") {
        start = new Date(cursor.getFullYear(), 0, 1);
        end = new Date(cursor.getFullYear(), 11, 31);
        label = String(cursor.getFullYear()); key = label;
        cursor = new Date(cursor.getFullYear() + 1, 0, 1);
      } else if (granularity === "quarterly") {
        const quarterMonth = Math.floor(cursor.getMonth() / 3) * 3;
        start = new Date(cursor.getFullYear(), quarterMonth, 1);
        end = new Date(cursor.getFullYear(), quarterMonth + 3, 0);
        label = "Q" + (Math.floor(quarterMonth / 3) + 1) + " " + cursor.getFullYear();
        key = cursor.getFullYear() + "-Q" + (Math.floor(quarterMonth / 3) + 1);
        cursor = new Date(cursor.getFullYear(), quarterMonth + 3, 1);
      } else {
        start = new Date(cursor.getFullYear(), cursor.getMonth(), 1);
        end = new Date(cursor.getFullYear(), cursor.getMonth() + 1, 0);
        label = start.toLocaleDateString(undefined, { month: "short", year: "numeric" });
        key = dateInput(start);
        cursor = new Date(cursor.getFullYear(), cursor.getMonth() + 1, 1);
      }
      const startText = dateInput(start), endText = dateInput(end);
      if (endText >= dateRange.from && startText <= dateRange.to) output.push({ key, label, start: startText, end: endText });
    }
    return output;
  })();
  const latestSnapshot = (bucket, findingScope = false) => {
    const candidates = snapshots.filter(item => item.date >= bucket.start && item.date <= bucket.end &&
      (!findingScope || item.metrics?.findingScope === "affected-and-verified-patched"));
    return candidates[candidates.length - 1] || null;
  };
  const postureHistory = buckets.map(bucket => {
    const snapshot = latestSnapshot(bucket, true);
    const metrics = snapshot?.metrics || {};
    return {
      period: bucket.label,
      total: snapshot ? metrics.totalFindings ?? "Not available" : "Not available",
      identified: snapshot ? metrics.identifiedAffectedFindings ?? "Not available" : "Not available",
      critical: snapshot ? metrics.criticalFindings ?? "Not available" : "Not available",
      high: snapshot ? metrics.highFindings ?? "Not available" : "Not available",
      open: snapshot ? metrics.openFindings ?? "Not available" : "Not available",
      patched: snapshot ? metrics.verifiedPatched ?? "Not available" : "Not available",
      kev: snapshot ? metrics.kevFindings ?? "Not available" : "Not available",
      epss: snapshot ? metrics.highEpssFindings ?? "Not available" : "Not available",
      snapshotDate: snapshot?.date || "Not available"
    };
  });
  const inventoryHistory = buckets.map(bucket => {
    const snapshot = latestSnapshot(bucket, false);
    const metrics = snapshot?.metrics || {};
    return {
      period: bucket.label,
      total: snapshot ? metrics.totalInventory ?? "Not available" : "Not available",
      complete: snapshot ? metrics.completeInventory ?? "Not available" : "Not available",
      incomplete: snapshot ? metrics.incompleteInventory ?? "Not available" : "Not available",
      completeness: snapshot ? (metrics.completenessPercent === undefined ? "Not available" : metrics.completenessPercent + "%") : "Not available",
      duplicates: snapshot ? metrics.duplicateRecords ?? "Not available" : "Not available",
      eolExpired: snapshot ? metrics.eolExpired ?? "Not available" : "Not available",
      eolUpcoming: snapshot ? metrics.eolUpcoming ?? "Not available" : "Not available",
      missingIdentifiers: snapshot ? metrics.missingIdentifiers ?? "Not available" : "Not available",
      missingSpoc: snapshot ? metrics.missingSpoc ?? "Not available" : "Not available",
      snapshotDate: snapshot?.date || "Not available"
    };
  });
  const trendHistory = buckets.map(bucket => {
    const events = auditLog.filter(item => {
      const value = item.changedAt || item.createdAt;
      const parsed = value ? new Date(value) : null;
      const stamp = parsed && !Number.isNaN(parsed.getTime()) ? dateInput(parsed) : "";
      return stamp && stamp >= bucket.start && stamp <= bucket.end;
    });
    const identifiedEvents = events.filter(item => String(item.event || item.action || "").toLowerCase() === "finding identified").length;
    const patchedEvents = events.filter(item => ["patch verified", "verified patched"].includes(String(item.event || item.action || "").toLowerCase())).length;
    const snapshot = latestSnapshot(bucket, true);
    const metrics = snapshot?.metrics || {};
    return {
      period: bucket.label,
      identified: identifiedEvents,
      patched: patchedEvents,
      open: snapshot ? metrics.openFindings ?? "Not available" : "Not available",
      critical: snapshot ? metrics.criticalFindings ?? "Not available" : "Not available",
      high: snapshot ? metrics.highFindings ?? "Not available" : "Not available",
      snapshotDate: snapshot?.date || "Not available"
    };
  });

  const reportTitle = report === "inventory" ? "Inventory Health Report" : report === "trends" ? "Vulnerability Trend Analysis" : report === "products" ? "Product Security Analysis" : report === "teams" ? "Team Impact Analysis" : "Security Posture Report";
  const exportRows = report === "teams"
    ? [["Team", "Tracked components", "Open", "In progress / patch applied", "Verified patched", "Critical components", "High components", "Affected products"], ...teamReportRows.map(item => [item.team, item.total, item.open, item.inProgress, item.patched, item.critical, item.high, item.products])]
    : report === "products"
    ? [["Product", "Affected components", "Pending", "In progress", "Closed / verified patched", "Critical components", "High components", "Medium components", "Low components", "Owning / assigned teams", "Closure rate"], ...productReportRows.map(item => [item.product, item.affected, item.pending, item.inProgress, item.closed, item.critical, item.high, item.medium, item.low, item.teamNames, item.closureRate + "%"]) ]
    : report === "inventory"
    ? [
      ["Inventory Health Metric", "Value"], ["Total inventory records", inventory.length], ["Complete records", complete],
      ["Incomplete records", incomplete], ["Data completeness", completeness + "%"], ["Potential duplicate records", duplicateGroups.reduce((sum, item) => sum + item.records - 1, 0)],
      ["Not updated in 90 days", staleInventory], ["Missing update date", inventoryWithoutDate], ["Missing CPE", missingCpe], ["Missing PURL", missingPurl], ["Missing both CPE and PURL", missingIdentifiers], ["Missing SPOC / owner", missingSpoc], ["End of support passed", lifecycleCounts.expired], ["End of support due within 90 days", lifecycleCounts.upcoming], ["Lifecycle date not provided", lifecycleCounts.unknown], [""], ["Missing field", "Records"], ...missingFields,
      [""], ["Team", "Inventory records"], ...teamInventoryCounts, [""], ["Period", "Total", "Complete", "Incomplete", "Completeness", "Potential duplicates", "EOL passed", "EOL due within 90 days", "Missing CPE/PURL", "Missing SPOC", "Snapshot date"],
      ...inventoryHistory.map(item => [item.period, item.total, item.complete, item.incomplete, item.completeness, item.duplicates, item.eolExpired, item.eolUpcoming, item.missingIdentifiers, item.missingSpoc, item.snapshotDate]),
      [""], ["Product", "Component", "Version", "Environment", "Team", "Updated"],
      ...inventory.map(row => [row.product || row.productId, row.component, row.version, row.environment, teams.find(team => team.id === row.teamId)?.name || row.teamId, row.updatedAt || row.versionUpdatedAt])
    ]
    : report === "trends"
      ? [["Period", "New findings recorded", "Verified patched events", "Open backlog", "Critical", "High", "Snapshot date"],
        ...trendHistory.map(item => [item.period, item.identified, item.patched, item.open, item.critical, item.high, item.snapshotDate])]
      : [
        ["Security Posture Metric", "Value"], ["Identified / affected components", identified.length], ["Tracked components", rows.length],
        ["Critical components", critical], ["High components", high], ["Open / actionable components", active.length],
        ["Verified patched components", rows.filter(row => String(row.status || "").toLowerCase() === "verified patched").length],
        ["CISA KEV components", kevCount], ["High EPSS components (>=0.10)", highEpss], ["Components older than 30 days", agingSummary[0][1]], ["Components older than 60 days", agingSummary[1][1]], ["Components older than 90 days", agingSummary[2][1]], [""], ["Severity", "Components"], ...severityRows,
        [""], ["Team", "Components"], ...teamCounts, [""], ["Product", "Components"], ...productCounts,
        [""], ["Component", "Product", "Severity", "CVSS", "CVE count", "Status"],
        ...rows.map(row => [row.component, row.product, severityOf(row), row.cvss ?? advisoryFor(row).cvss, row.cveCount || 1, row.status])
      ];

  function downloadTable(fileName, table, excel = false) {
    const quote = value => '"' + String(value ?? "").replace(/"/g, '""') + '"';
    let content, type, extension;
    if (excel) {
      const xmlEscape = value => String(value ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
      content = '<?xml version="1.0"?>' +
        '<Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet" xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet">' +
        '<Worksheet ss:Name="Threavise Report"><Table>' +
        table.map(line => "<Row>" + line.map(value => "<Cell><Data ss:Type=\"String\">" + xmlEscape(value) + "</Data></Cell>").join("") + "</Row>").join("") +
        "</Table></Worksheet></Workbook>";
      type = "application/vnd.ms-excel;charset=utf-8"; extension = ".xls";
    } else {
      content = "\uFEFF" + table.map(line => line.map(quote).join(",")).join("\r\n");
      type = "text/csv;charset=utf-8"; extension = ".csv";
    }
    const url = URL.createObjectURL(new Blob([content], { type }));
    const link = document.createElement("a"); link.href = url; link.download = fileName + extension; link.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  const trendMax = Math.max(1, ...trendHistory.flatMap(item => [Number(item.identified) || 0, Number(item.patched) || 0]));
  const trendChart = <div className="reports-trend-chart">{trendHistory.length ? trendHistory.map(item => <div className="reports-trend-row" key={item.period}>
    <span className="reports-trend-label">{item.period}</span>
    <span className="reports-trend-bars">
      <span className="reports-trend-bar"><i style={{ width: ((Number(item.identified) || 0) / trendMax * 100) + "%" }} /></span>
      <span className="reports-trend-bar resolved"><i style={{ width: ((Number(item.patched) || 0) / trendMax * 100) + "%" }} /></span>
    </span>
    <span className="reports-trend-numbers">New {item.identified} · Fixed {item.patched}</span>
  </div>) : <div className="reports-empty">No periods are available for the selected range.</div>}</div>;

  return (
    <section className="reports-page">
      <PageHeading eyebrow="EXECUTIVE VISIBILITY" title="Reports" description={data?.scope === "team" ? "Team-specific component security posture, affected products and remediation progress." : "Generate organization-wide security posture, inventory health and vulnerability trends on demand."}
        actions={<button className="secondary-button" type="button" onClick={() => window.print()} disabled={!data || loading}>Print / Save PDF</button>} />
      <ModuleError error={error} retry={load} />
      {data?.snapshotWarning && <div className="error-banner">Snapshot warning: {data.snapshotWarning}</div>}
      <div className="report-controls reports-toolbar">
        <label>Report<select value={report} onChange={event => setReport(event.target.value)}><option value="posture">Security Posture</option><option value="inventory">Inventory Health</option><option value="products">Product-wise Analysis</option><option value="teams">Team Impact Analysis</option><option value="trends">Vulnerability Trend Analysis</option></select></label>
        <label>Period<select value={period} onChange={event => setPeriod(event.target.value)}><option value="3">Last 3 months</option><option value="6">Last 6 months</option><option value="12">Last 12 months</option><option value="current-year">Current year</option><option value="previous-year">Previous year</option><option value="custom">Custom date range</option></select></label>
        <label>Group by<select value={groupBy} onChange={event => setGroupBy(event.target.value)}><option value="components">Components (deduplicated)</option><option value="cves">Individual CVEs</option></select></label>
        <label>Period grouping<select value={granularity} onChange={event => setGranularity(event.target.value)}><option value="monthly">Monthly</option><option value="quarterly">Quarterly</option><option value="yearly">Yearly</option></select></label>
        <label>From<input type="date" value={period === "custom" ? customFrom : dateRange.from} max={(period === "custom" ? customTo : dateRange.to) || undefined} onChange={event => { setCustomFrom(event.target.value); setPeriod("custom"); }} /></label>
        <label>To<input type="date" value={period === "custom" ? customTo : dateRange.to} min={(period === "custom" ? customFrom : dateRange.from) || undefined} onChange={event => { setCustomTo(event.target.value); setPeriod("custom"); }} /></label>
        <button className="primary-button" type="button" onClick={load} disabled={loading || !validRange}>{loading ? "Generating…" : "Generate Report"}</button>
        <button className="secondary-button" type="button" onClick={() => downloadTable("Threavise_Report_" + report, exportRows)} disabled={!data}>Download CSV</button>
        <button className="secondary-button" type="button" onClick={() => downloadTable("Threavise_Report_" + report, exportRows, true)} disabled={!data}>Export Excel</button>
      </div>
      <div className="reports-status" role="status" aria-live="polite">{loading ? "Generating report…" : data ? "Report generated. " + snapshots.length + " historical snapshot date(s) available." : "Select a period or date range, then click Generate Report."}</div>
      {data?.scope === "team" && <div className="subtle-note reports-scope-note">Team-scoped report: only findings, products, inventory and remediation history assigned to your team are included. Organization-wide historical snapshots are not exposed in team reports.</div>}
      {data?.scope === "organization" && <div className="subtle-note reports-scope-note">Organization-wide report: includes all teams visible to your administrator account.</div>}
      {!validRange && !loading && <div className="error-banner">The report start date must be earlier than or equal to the end date.</div>}
      {loading ? <ModuleLoading label="Generating report…" /> : !data ? <EmptyRows>Choose a period or date range, then click Generate Report.</EmptyRows> : data && validRange ? <>
        <div className="reports-section-title"><h2>{reportTitle}</h2><span>{period === "custom" ? dateRange.from + " to " + dateRange.to : period === "current-year" ? "Current year" : period === "previous-year" ? "Previous year" : "Last " + period + " months"} · Grouped {granularity}</span></div>
        {report === "teams" ? <>
          <div className="metric-grid module-metrics">
            <MetricCardModule title="Teams represented" value={teamReportRows.length.toLocaleString()} detail="Teams with tracked findings" />
            <MetricCardModule title="Tracked findings" value={teamReportRows.reduce((sum, item) => sum + item.total, 0).toLocaleString()} detail="Affected and verified-patched findings" />
            <MetricCardModule title="Open / acknowledged" value={teamReportRows.reduce((sum, item) => sum + item.open, 0).toLocaleString()} detail="Awaiting remediation action" />
            <MetricCardModule title="Verified patched" value={teamReportRows.reduce((sum, item) => sum + item.patched, 0).toLocaleString()} detail="Confirmed through inventory verification" />
          </div>
          <div className="reports-grid">
            <Card title="Team impact and remediation" description="Finding counts grouped by owning team. Team accounts see only their assigned team's records.">
              <DataTable columns={[
                { key: "team", label: "Team", render: row => <strong>{row.team}</strong> },
                { key: "total", label: groupBy === "components" ? "Tracked components" : "Tracked CVEs" }, { key: "open", label: "Open" },
                { key: "inProgress", label: "In progress / patch applied" }, { key: "patched", label: "Verified patched" },
                { key: "critical", label: groupBy === "components" ? "Critical components" : "Critical CVEs" }, { key: "high", label: groupBy === "components" ? "High components" : "High CVEs" }, { key: "products", label: "Affected products" }
              ]} rows={teamReportRows} empty="No team-linked impact findings are available." />
            </Card>
            <Card title="Team product exposure" description="Products associated with current team findings, ranked by affected count.">
              <DataTable columns={[
                { key: "product", label: "Product" }, { key: "affected", label: "Affected" },
                { key: "pending", label: "Pending" }, { key: "inProgress", label: "In progress" },
                { key: "closed", label: "Verified patched" }, { key: "closureRate", label: "Closure rate", render: row => row.closureRate + "%" }
              ]} rows={productReportRows} empty="No affected products are available for this team." />
            </Card>
          </div>
        </> : report === "products" ? <>
          <div className="metric-grid module-metrics">
            <MetricCardModule title="Affected findings" value={productTotals.affected.toLocaleString()} detail="Currently actionable affected findings" />
            <MetricCardModule title="Pending" value={productTotals.pending.toLocaleString()} detail="Open or acknowledged" />
            <MetricCardModule title="In progress" value={productTotals.inProgress.toLocaleString()} detail="Remediation underway or awaiting validation" />
            <MetricCardModule title="Closed / verified" value={productTotals.closed.toLocaleString()} detail="Verified patched findings" />
          </div>
          <div className="reports-grid">
            <Card title="Product-wise remediation status" description="Current affected findings and verified closures grouped by product.">
              <DataTable columns={[
                { key: "product", label: "Product", render: row => <strong>{row.product}</strong> },
                { key: "affected", label: "Affected" }, { key: "pending", label: "Pending" },
                { key: "inProgress", label: "In progress" }, { key: "closed", label: "Closed" },
                { key: "closureRate", label: "Closure rate", render: row => row.closureRate + "%" }
              ]} rows={productReportRows} empty="No product-linked affected findings are available." />
            </Card>
            <Card title="Product risk and ownership" description="Severity exposure and the teams associated with each product.">
              <DataTable columns={[
                { key: "product", label: "Product" }, { key: "critical", label: "Critical" },
                { key: "high", label: "High" }, { key: "medium", label: "Medium" },
                { key: "low", label: "Low" },
                { key: "teamNames", label: "Teams" }
              ]} rows={productReportRows} empty="No product risk data is available." />
            </Card>
          </div>
          <Card title="Product exposure comparison" description="Products are ranked by currently affected findings; closed findings are excluded from this exposure view.">
            <div className="reports-trend-chart">{productReportRows.length ? productReportRows.slice(0, 12).map(item => {
              const max = Math.max(1, ...productReportRows.map(row => row.affected));
              return <div className="reports-trend-row" key={item.product}>
                <span className="reports-trend-label">{item.product}</span>
                <span className="reports-trend-bars"><span className="reports-trend-bar"><i style={{ width: (item.affected / max * 100) + "%" }} /></span></span>
                <span className="reports-trend-numbers">{item.affected} affected · {item.pending} pending · {item.inProgress} in progress</span>
              </div>;
            }) : <div className="reports-empty">No product-linked findings are available.</div>}</div>
          </Card>
        </> : report === "inventory" ? <>
          <div className="metric-grid module-metrics">
            <MetricCardModule title="Total inventory" value={inventory.length.toLocaleString()} detail="Product and on-premises components" />
            <MetricCardModule title="Complete records" value={complete.toLocaleString()} detail={completeness + "% of recorded inventory"} />
            <MetricCardModule title="Incomplete records" value={incomplete.toLocaleString()} detail="At least one required field is missing" />
            <MetricCardModule title="Data completeness" value={completeness + "%"} detail="Product, component, version, environment and team" />
            <MetricCardModule title="Potential duplicates" value={duplicateGroups.reduce((sum, item) => sum + item.records - 1, 0).toLocaleString()} detail="Complete identity matches; candidates for review" />
            <MetricCardModule title="Not updated >90 days" value={staleInventory.toLocaleString()} detail="Based on stored inventory timestamps" />
            <MetricCardModule title="No update date" value={inventoryWithoutDate.toLocaleString()} detail="No usable update or creation timestamp" />
            <MetricCardModule title="End of support passed" value={lifecycleCounts.expired.toLocaleString()} detail="Based only on lifecycle dates recorded in inventory" />
            <MetricCardModule title="Support due within 90 days" value={lifecycleCounts.upcoming.toLocaleString()} detail="Requires lifecycle dates to be maintained" />
            <MetricCardModule title="Lifecycle date missing" value={lifecycleCounts.unknown.toLocaleString()} detail="No EOL or end-of-support date recorded" />
            <MetricCardModule title="Missing CPE / PURL" value={missingIdentifiers.toLocaleString()} detail="Components without a machine-readable identifier" />
            <MetricCardModule title="Missing SPOC / owner" value={missingSpoc.toLocaleString()} detail="Inventory ownership is not assigned" />
            <MetricCardModule title="Internet-facing assets" value={internetFacingAssets.toLocaleString()} detail="Only explicit SBOM exposure properties are counted" />
            <MetricCardModule title="Critical internet-facing" value={criticalInternetFacingAssets.toLocaleString()} detail="Explicitly marked Critical or Tier 1 assets" />
            <MetricCardModule title="Exposure unknown" value={exposureUnknown.toLocaleString()} detail="No explicit internet exposure value recorded" />

          </div>
          <div className="reports-grid">
            <Card title="Missing inventory information" description="Number of inventory records missing each required field.">
              <DataTable columns={[{ key: "field", label: "Missing field" }, { key: "count", label: "Records" }]} rows={missingFields.map(item => ({ field: item[0], count: item[1] }))} />
            </Card>
            <Card title="Inventory by team" description="Current component ownership distribution.">
              <DataTable columns={[{ key: "team", label: "Team" }, { key: "count", label: "Records" }]} rows={teamInventoryCounts.map(item => ({ team: item[0], count: item[1] }))} />
            </Card>
          </div>
          <Card title="Component support lifecycle" description="Lifecycle is evaluated only when an EOL or end-of-support date is recorded. Unknown means the inventory record has no usable lifecycle date.">
            <DataTable columns={[{ key: "product", label: "Product" }, { key: "component", label: "Component" }, { key: "version", label: "Version" }, { key: "lifecycleDate", label: "Lifecycle date" }, { key: "state", label: "Support status" }]} rows={lifecycleRows.slice(0, 100)} empty="No inventory records are available." />
          </Card>
                    <Card title="Potential duplicate groups" description="Matching product, component, version, environment and team. These are review candidates, not automatic duplicate decisions.">
            <DataTable columns={[{ key: "product", label: "Product" }, { key: "component", label: "Component" }, { key: "version", label: "Version" }, { key: "environment", label: "Environment" }, { key: "records", label: "Records" }]} rows={duplicateGroups} empty="No complete duplicate identity groups were detected." />
          </Card>
          <Card title="Period-wise inventory health" description="Last recorded snapshot in each selected period. Historical values are unavailable where no snapshot was saved.">
            <DataTable columns={[{ key: "period", label: "Period" }, { key: "total", label: "Total inventory" }, { key: "complete", label: "Complete" }, { key: "incomplete", label: "Incomplete" }, { key: "completeness", label: "Completeness" }, { key: "duplicates", label: "Potential duplicates" }, { key: "eolExpired", label: "EOL passed" }, { key: "eolUpcoming", label: "EOL due ≤90d" }, { key: "missingIdentifiers", label: "Missing CPE/PURL" }, { key: "missingSpoc", label: "Missing SPOC" }, { key: "snapshotDate", label: "Snapshot date" }]} rows={inventoryHistory} />
          </Card>
          <Card title="Inventory records" description={"Showing up to 100 of " + inventory.length.toLocaleString() + " current inventory records."}>
            <DataTable columns={[{ key: "product", label: "Product", render: row => row.product || row.productId || "—" }, { key: "component", label: "Component" }, { key: "version", label: "Version" }, { key: "environment", label: "Environment" }, { key: "team", label: "Team", render: row => teams.find(team => team.id === row.teamId)?.name || row.teamId || "—" }, { key: "updatedAt", label: "Updated", render: row => dateLabel(row.versionUpdatedAt || row.updatedAt || row.createdAt) }]} rows={inventory.slice(0, 100)} empty="No inventory is available." />
          </Card>
        </> : report === "trends" ? <>
          <div className="metric-grid module-metrics">
            <MetricCardModule title="New finding events" value={trendHistory.reduce((sum, item) => sum + item.identified, 0).toLocaleString()} detail="Dated audit events within the selected range" />
            <MetricCardModule title="Verified patch events" value={trendHistory.reduce((sum, item) => sum + item.patched, 0).toLocaleString()} detail="Dated remediation audit events" />
            <MetricCardModule title="Latest tracked findings" value={rows.length.toLocaleString()} detail="Current affected and verified-patched findings" />
            <MetricCardModule title="Historical periods" value={buckets.length.toLocaleString()} detail={granularity + " periods in selected range"} />
          </div>
          <Card title="Identified vs. verified patched" description="Finding identification and patch verification are counted from dated remediation audit events.">
            <div className="reports-chart-legend"><span><i /> New findings</span><span className="resolved"><i /> Verified patched</span></div>
            {trendChart}
          </Card>
          <Card title="Period-end vulnerability position" description="The last eligible daily snapshot in each period; no backlog values are estimated.">
            <DataTable columns={[{ key: "period", label: "Period" }, { key: "open", label: "Open backlog" }, { key: "critical", label: "Critical" }, { key: "high", label: "High" }, { key: "snapshotDate", label: "Snapshot date" }]} rows={trendHistory} />
          </Card>
          <Card title="Period-wise trend details" description={"Audit event counts and saved snapshot metrics · " + dateRange.from + " to " + dateRange.to}>
            <DataTable columns={[{ key: "period", label: "Period" }, { key: "identified", label: "New findings" }, { key: "patched", label: "Verified patched" }, { key: "open", label: "Open backlog" }, { key: "critical", label: "Critical" }, { key: "high", label: "High" }, { key: "snapshotDate", label: "Snapshot date" }]} rows={trendHistory} />
          </Card>
        </> : <>
          <div className="metric-grid module-metrics">
            <MetricCardModule title={groupBy === "components" ? "Total components" : "Total CVEs"} value={rows.length.toLocaleString()} detail="Affected and verified-patched records" />
            <MetricCardModule title={groupBy === "components" ? "Identified / affected components" : "Identified / affected CVEs"} value={identified.length.toLocaleString()} detail="Not yet verified patched" />
            <MetricCardModule title={groupBy === "components" ? "Critical components" : "Critical CVEs"} value={critical.toLocaleString()} detail="Highest severity among grouped CVEs" />
            <MetricCardModule title={groupBy === "components" ? "High components" : "High CVEs"} value={high.toLocaleString()} detail="Severity High or CVSS 7–8.9" />
            <MetricCardModule title={groupBy === "components" ? "Open / actionable components" : "Open / actionable CVEs"} value={active.length.toLocaleString()} detail="Open, acknowledged, in progress or awaiting validation" />
            <MetricCardModule title="Verified patched" value={(rows.length - identified.length).toLocaleString()} detail="Verified through inventory confirmation" />
            <MetricCardModule title="CISA KEV" value={kevCount.toLocaleString()} detail="Known exploited vulnerability matches" />
            <MetricCardModule title="High EPSS" value={highEpss.toLocaleString()} detail="EPSS score ≥ 0.10" />

          </div>
          <div className="reports-grid">
            <Card title="Finding age profile" description="Age is calculated from the recorded identification or first-seen timestamp; missing timestamps remain unknown.">
              <DataTable columns={[{ key: "age", label: "Age band" }, { key: "count", label: "Findings" }]} rows={agingSummary.map(item => ({ age: item[0], count: item[1] }))} />
            </Card>
            <Card title="Component severity distribution" description={groupBy === "components" ? "Each component is counted once at its highest associated CVE severity." : "Individual CVE records are counted by severity."}>
              <div className="reports-bar-list">{severityRows.map(item => <div className="reports-bar-row" key={item[0]}><span className="reports-bar-label">{item[0]}</span><span className="reports-bar-track"><i style={{ width: ((item[1] / Math.max(1, ...severityRows.map(value => value[1]))) * 100) + "%" }} /></span><strong className="reports-bar-value">{item[1]}</strong></div>)}</div>
            </Card>
            <Card title="Components by team" description={groupBy === "components" ? "Top 10 team groupings. Each component is counted once, regardless of its CVE count." : "Top 10 team groupings by individual CVE."}>
              <DataTable columns={[{ key: "team", label: "Team" }, { key: "count", label: groupBy === "components" ? "Components" : "CVEs" }]} rows={teamCounts.map(item => ({ team: item[0], count: item[1] }))} />
            </Card>
            <Card title="Components by product" description={groupBy === "components" ? "Top 10 product groupings. Each component is counted once." : "Top 10 product groupings by individual CVE."}>
              <DataTable columns={[{ key: "product", label: "Product" }, { key: "count", label: groupBy === "components" ? "Components" : "CVEs" }]} rows={productCounts.map(item => ({ product: item[0], count: item[1] }))} />
            </Card>
          </div>

        </>}
      </> : !loading && data ? <EmptyRows>No report data is available.</EmptyRows> : null}
      {data && <div className="reports-data-note">Generated: {dateLabel(data.generatedAt)} · {snapshots.length} snapshot date(s) available. Historical trend values use saved snapshots and dated audit events only; missing periods are not estimated. Inventory completeness measures required fields and does not mean every component has been assessed against every advisory. Viewer: {user.displayName || user.username || user.role}.</div>}
    </section>
  );
}

function AdministrationPage({ user, initialTab = "users" }) {
  const [tab, setTab] = useState(initialTab);
  useEffect(() => { setTab(initialTab); }, [initialTab]);
  const [users, setUsers] = useState([]);
  const [teams, setTeams] = useState([]);
  const [auth, setAuth] = useState(null);
  const [criticalModuleEnabled,setCriticalModuleEnabled]=useState(true);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [userForm, setUserForm] = useState(null);
  const [teamForm, setTeamForm] = useState(null);
  const [authForm, setAuthForm] = useState({});
  const [storageHealth, setStorageHealth] = useState(null);
  const [healthBusy, setHealthBusy] = useState(false);
  const [testRecipient, setTestRecipient] = useState("");
  const superAdmin = String(user?.role || "").toLowerCase() === "superadmin";
  const loadRequestSequence = useRef(0);
  const directoryRequestSequence = useRef(0);

  const load = useCallback(async () => {
    const requestId = ++loadRequestSequence.current;
    const directoryRequestId = ++directoryRequestSequence.current;
    setLoading(true); setError("");
    try {
      const requests = [api("/api/users")];
      if (superAdmin) requests.push(api("/api/admin/auth-config"),api("/api/admin/critical-advisory-module"));
      const values = await Promise.all(requests);
      if (directoryRequestId === directoryRequestSequence.current) {
        setUsers(values[0]?.users || []); setTeams(values[0]?.teams || []);
      }
      if (requestId === loadRequestSequence.current) {
        if (superAdmin) { setAuth(values[1]); setAuthForm(values[1]); setCriticalModuleEnabled(values[2]?.enabled!==false); }
      }
    } catch (requestError) {
      if (requestId === loadRequestSequence.current) setError(shortError(requestError));
    } finally {
      if (requestId === loadRequestSequence.current) setLoading(false);
    }
  }, [superAdmin, initialTab]);
  useEffect(() => {
    void load();
    return () => {
      loadRequestSequence.current += 1;
      directoryRequestSequence.current += 1;
    };
  }, [load]);

  // Keep the directory current when another administrator changes users or teams.
  const refreshDirectory = useCallback(async () => {
    const requestId = ++directoryRequestSequence.current;
    try {
      const result = await api("/api/users");
      if (requestId === directoryRequestSequence.current) {
        setUsers(result?.users || []);
        setTeams(result?.teams || []);
      }
    } catch {
      // Background refresh failures should not disrupt an active admin workflow.
    }
  }, []);
  useEffect(() => {
    let refreshing = false;
    const refresh = async () => {
      if (refreshing || document.visibilityState !== "visible") return;
      refreshing = true;
      try { await refreshDirectory(); } finally { refreshing = false; }
    };
    const timer = window.setInterval(refresh, 15000);
    const onFocus = () => refresh();
    const onVisibility = () => { if (document.visibilityState === "visible") refresh(); };
    window.addEventListener("focus", onFocus);
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener("focus", onFocus);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [refreshDirectory]);

  function editUser(item = null) {
    setUserForm(item ? { id: item.id, username: item.username || "", email: item.email || "", password: "", role: item.role || "analyst", teamIds: [...(item.teamIds || [])], active: item.active !== false, isSpoc: !!item.isSpoc } : { username: "", email: "", password: "", role: "analyst", teamIds: [], active: true, isSpoc: false });
  }
  async function saveUser(event) {
    event.preventDefault(); setBusy(true); setError("");
    const body = { ...userForm, teamIds: [...new Set(userForm.teamIds || [])] }; delete body.id; delete body.displayName;
    if (userForm.id && !body.password) delete body.password;
    try {
      await api(userForm.id ? "/api/users/" + userForm.id : "/api/users", { method: userForm.id ? "PUT" : "POST", body });
      setUserForm(null); setNotice("User account saved."); await load();
    } catch (requestError) { setError(shortError(requestError)); }
    finally { setBusy(false); }
  }
  async function removeUser(item) {
    if (!window.confirm("Remove user " + item.username + "?")) return;
    try { await api("/api/users/" + item.id, { method: "DELETE" }); setNotice("User removed."); await load(); }
    catch (requestError) { setError(shortError(requestError)); }
  }
  function editTeam(item = null) { setTeamForm(item ? { ...item, criticalAdvisoryAccess: item.criticalAdvisoryAccess === true } : { name: "", description: "", criticalAdvisoryAccess: false }); }
  async function saveTeam(event) {
    event.preventDefault(); setBusy(true); setError("");
    try {
      await api(teamForm.id ? "/api/teams/" + teamForm.id : "/api/teams", { method: teamForm.id ? "PUT" : "POST", body: { name: teamForm.name, description: teamForm.description, criticalAdvisoryAccess: teamForm.criticalAdvisoryAccess === true } });
      setTeamForm(null); setNotice("Team saved."); await load();
    } catch (requestError) { setError(shortError(requestError)); }
    finally { setBusy(false); }
  }
  async function removeTeam(item) {
    if (!window.confirm("Delete team " + item.name + "? Teams linked to products, inventory components or impact findings cannot be deleted. Reassign those records first.")) return;
    try { await api("/api/teams/" + item.id, { method: "DELETE" }); setNotice("Team removed."); await load(); }
    catch (requestError) { setError(shortError(requestError)); }
  }
  async function checkStorageHealth() {
    setHealthBusy(true); setError("");
    try { setStorageHealth(await api("/api/admin/storage-health")); }
    catch (requestError) { setStorageHealth({ connected: false, error: shortError(requestError) }); }
    finally { setHealthBusy(false); }
  }
  async function sendEmailTest() {
    if (!testRecipient.trim()) { setError("Enter a test recipient email address."); return; }
    setBusy(true); setError(""); setNotice("");
    try {
      const result = await api("/api/admin/email-test", { method: "POST", body: { to: testRecipient.trim() } });
      setNotice(result.message || "Test email sent.");
    } catch (requestError) { setError(shortError(requestError)); }
    finally { setBusy(false); }
  }
  async function toggleCriticalModule(event) {
    const enabled=event.target.checked;setBusy(true);setError("");setNotice("");
    try { const result=await api("/api/admin/critical-advisory-module",{method:"PUT",body:{enabled}});setCriticalModuleEnabled(result.enabled!==false);setNotice(result.enabled?"Critical Advisory Management enabled.":"Critical Advisory Management disabled. Existing data is retained."); }
    catch(requestError){setError(shortError(requestError));}
    finally{setBusy(false);}
  }
  async function saveAuth(event) {
    event.preventDefault(); setBusy(true); setError("");
    const body = {
      GOOGLE_SSO_ENABLED: String(!!authForm.googleSsoEnabled),
      GOOGLE_ALLOWED_DOMAINS: authForm.allowedGoogleDomains || "",
      GOOGLE_CLIENT_ID: authForm.googleClientId || "",
      GOOGLE_REDIRECT_URI: authForm.googleRedirectUri || "",
      SMTP_HOST: authForm.smtpHost || "",
      SMTP_PORT: Number(authForm.smtpPort || 587),
      SMTP_SECURE: String(!!authForm.smtpSecure),
      SMTP_USER: authForm.smtpUser || "",
      SMTP_FROM: authForm.smtpFrom || ""
    };
    if (authForm.googleClientSecret) body.GOOGLE_CLIENT_SECRET = authForm.googleClientSecret;
    if (authForm.smtpPassword) body.SMTP_PASS = authForm.smtpPassword;
    try {
      const result = await api("/api/admin/auth-config", { method: "POST", body });
      setAuthForm(value => ({ ...value, googleClientSecret: "", smtpPassword: "" }));
      setAuth(value => ({ ...value, ...result })); setNotice("Authentication and email configuration saved.");
    } catch (requestError) { setError(shortError(requestError)); }
    finally { setBusy(false); }
  }

  return (
    <section>
      <PageHeading eyebrow={initialTab === "settings" ? "PLATFORM CONFIGURATION" : "ACCESS CONTROL"} title={tab === "settings" ? "Configurations" : tab === "teams" ? "Team Management" : "User Management"} description={tab === "settings" ? "Manage database health, Google Workspace sign-on, and SMTP email delivery." : tab === "teams" ? "Create teams and maintain the team membership structure." : "Manage user accounts, roles, SPOCs, and team access."} />
      <ModuleError error={error} retry={load} />
      {notice && <div className="success-notice">{notice}<button type="button" onClick={() => setNotice("")}>Dismiss</button></div>}
      {initialTab !== "settings" && <div className="module-tabs legacy-module-tabs" role="tablist" aria-label="Team Management modules">
        <button className={tab === "teams" ? "active" : ""} onClick={() => setTab("teams")} type="button" role="tab" aria-selected={tab === "teams"}>Team Management</button>
        <button className={tab === "users" ? "active" : ""} onClick={() => setTab("users")} type="button" role="tab" aria-selected={tab === "users"}>User Management</button>
      </div>}
      {tab === "users" && <Card title="User accounts" description="Roles and team membership determine application access."
        actions={<button className="primary-button" type="button" onClick={() => editUser()}>+ Add user</button>}>
        {loading ? <ModuleLoading /> : <DataTable columns={[
          { key: "username", label: "Username", render: row => <><strong>{row.username}</strong><div className="table-sub">{row.email || "No email"}</div></> },
          { key: "role", label: "Role", render: row => <StatusTag value={row.role} /> },
          { key: "teams", label: "Teams", render: row => (row.teamIds || []).map(id => teams.find(team => team.id === id)?.name || id).join(", ") || "—" },
          { key: "active", label: "Status", render: row => <StatusTag value={row.active === false ? "Disabled" : "Active"} /> },
          { key: "actions", label: "Actions", render: row => <div className="table-actions"><button className="text-button" type="button" onClick={() => editUser(row)}>Edit</button>{String(row.role || "").toLowerCase() !== "superadmin" && row.id !== user.id && <button className="text-button danger-text" type="button" onClick={() => removeUser(row)}>Remove</button>}</div> }
        ]} rows={users} empty="No users found." />}
      </Card>}
      {tab === "teams" && <Card title="Teams" description="Assign team membership to users and product ownership to teams."
        actions={<button className="primary-button" type="button" onClick={() => editTeam()}>+ Add team</button>}>
        {loading ? <ModuleLoading /> : <DataTable columns={[
          { key: "name", label: "Team", render: row => <strong>{row.name}</strong> },
          { key: "description", label: "Description" },
          { key: "members", label: "Members", render: row => users.filter(item => (item.teamIds || []).includes(row.id)).length },
          { key: "actions", label: "Actions", render: row => <div className="table-actions"><button className="text-button" type="button" onClick={() => editTeam(row)}>Edit</button><button className="text-button danger-text" type="button" onClick={() => removeTeam(row)}>Remove</button></div> }
        ]} rows={teams} empty="No teams found." />}
      </Card>}
      {tab === "settings" && superAdmin && <>        <Card title="Critical Advisory Management" description="Turn the complete module on or off. Disabling stops module access and background processing. Existing advisory records and configuration are retained.">
          <label className="inline-check"><input type="checkbox" checked={criticalModuleEnabled} disabled={busy||loading} onChange={toggleCriticalModule}/> Enable Critical Advisory Management</label>
          <div className="field-wide subtle-note">Status: {criticalModuleEnabled?"Enabled":"Disabled"} · You can re-enable this module at any time.</div>
        </Card>

        <Card title="Database & storage health" description="Probe the configured Prisma Postgres connection without modifying any records."
          actions={<button type="button" className="secondary-button" onClick={checkStorageHealth} disabled={healthBusy}>{healthBusy ? "Checking…" : "Check connection"}</button>}>
          {storageHealth ? <div className="details-grid"><div><span>Connection</span><strong>{storageHealth.connected ? "Connected" : "Not connected"}</strong></div><div><span>Mode</span><strong>{storageHealth.storageMode || storageHealth.mode || "—"}</strong></div><div><span>Last persisted</span><strong>{dateLabel(storageHealth.lastPersistedAt)}</strong></div><div><span>Reconnect count</span><strong>{storageHealth.reconnectCount ?? "—"}</strong></div></div> : <div className="subtle-note">Not checked yet.</div>}
          {storageHealth?.message && <div className="subtle-note">{storageHealth.message}</div>}
          {storageHealth?.error && <div className="error-banner">{storageHealth.error}</div>}
        </Card>
        <Card title="Authentication and email" description="Credentials are stored by the backend. Existing secret values are never retrieved into this form.">
        <form className="module-form" onSubmit={saveAuth}>
          <div className="field-wide settings-subheading">Google Workspace single sign-on</div>
          <label className="inline-check field-wide"><input type="checkbox" checked={!!authForm.googleSsoEnabled} onChange={e => setAuthForm({ ...authForm, googleSsoEnabled: e.target.checked })} /> Enable Google Workspace SSO</label>
          <Field label="Allowed Workspace domains"><input value={authForm.allowedGoogleDomains || ""} onChange={e => setAuthForm({ ...authForm, allowedGoogleDomains: e.target.value })} placeholder="company.com, subsidiary.com" /></Field>
          <Field label="Google OAuth client ID"><input value={authForm.googleClientId || ""} onChange={e => setAuthForm({ ...authForm, googleClientId: e.target.value })} /></Field>
          <Field label="Google OAuth callback URL"><input value={authForm.googleRedirectUri || ""} onChange={e => setAuthForm({ ...authForm, googleRedirectUri: e.target.value })} placeholder="https://your-host/auth/google/callback" /></Field>
          <Field label="Google OAuth client secret"><input type="password" value={authForm.googleClientSecret || ""} onChange={e => setAuthForm({ ...authForm, googleClientSecret: e.target.value })} placeholder={auth?.googleClientSecretSet ? "Configured — leave blank to keep" : "Enter client secret"} /></Field>
          <div className="field-wide settings-subheading">SMTP email delivery</div>
          <Field label="SMTP host"><input value={authForm.smtpHost || ""} onChange={e => setAuthForm({ ...authForm, smtpHost: e.target.value })} /></Field>
          <Field label="SMTP port"><input type="number" min="1" max="65535" value={authForm.smtpPort || 587} onChange={e => setAuthForm({ ...authForm, smtpPort: e.target.value })} /></Field>
          <label className="inline-check"><input type="checkbox" checked={!!authForm.smtpSecure} onChange={e => setAuthForm({ ...authForm, smtpSecure: e.target.checked })} /> Use TLS / secure connection</label>
          <Field label="SMTP username"><input value={authForm.smtpUser || ""} onChange={e => setAuthForm({ ...authForm, smtpUser: e.target.value })} /></Field>
          <Field label="SMTP password"><input type="password" value={authForm.smtpPassword || ""} onChange={e => setAuthForm({ ...authForm, smtpPassword: e.target.value })} placeholder={auth?.smtpPasswordSet ? "Configured — leave blank to keep" : "Enter password"} /></Field>
          <Field label="Sender email"><input type="email" value={authForm.smtpFrom || ""} onChange={e => setAuthForm({ ...authForm, smtpFrom: e.target.value })} /></Field>
          <Field label="Test recipient email"><input type="email" value={testRecipient} onChange={e => setTestRecipient(e.target.value)} placeholder="Your email address" /></Field>
          <div className="field-wide"><button className="secondary-button" type="button" onClick={sendEmailTest} disabled={busy || !auth?.smtpConfigured}>Send test email</button></div>
          <div className="field-wide"><FormActions busy={busy} onCancel={load} saveLabel="Save configuration" /></div>
          <div className="field-wide subtle-note">SMTP configured: {auth?.smtpConfigured ? "Yes" : "No"} · Google client secret configured: {auth?.googleClientSecretSet ? "Yes" : "No"}</div>
        </form>
      </Card>
      </>}
      {userForm && <Card title={userForm.id ? "Edit user" : "Create user"}>
        <form className="module-form" onSubmit={saveUser}>
          <Field label="Username"><input required value={userForm.username} onChange={e => setUserForm({ ...userForm, username: e.target.value })} /></Field>
          <Field label="Email"><input type="email" value={userForm.email} onChange={e => setUserForm({ ...userForm, email: e.target.value })} /></Field>
          <Field label="Password"><input type="password" minLength="10" required={!userForm.id} value={userForm.password} onChange={e => setUserForm({ ...userForm, password: e.target.value })} placeholder={userForm.id ? "Leave blank to keep current" : "Minimum 10 characters"} /></Field>
          <Field label="Role"><select value={userForm.role} onChange={e => setUserForm({ ...userForm, role: e.target.value })}>{(superAdmin ? ["superadmin", "admin", "analyst", "viewer"] : ["analyst", "viewer"]).map(role => <option key={role}>{role}</option>)}</select></Field>
          <div className="field-wide"><label className="field-label">Team membership</label><div className="team-membership-picker">{teams.map(team => <label className="inline-check" key={team.id}><input type="checkbox" checked={(userForm.teamIds || []).includes(team.id)} onChange={event => setUserForm(current => ({ ...current, teamIds: event.target.checked ? [...new Set([...(current.teamIds || []), team.id])] : (current.teamIds || []).filter(id => id !== team.id) }))} /> {team.name}</label>)}{!teams.length && <span className="subtle-note">Create a team before assigning users.</span>}</div><small className="field-hint">Users can belong to more than one team. Product access follows these team memberships.</small></div>
          <Field label="Account status"><select value={String(userForm.active)} onChange={e => setUserForm({ ...userForm, active: e.target.value === "true" })}><option value="true">Active</option><option value="false">Disabled</option></select></Field>
          <label className="inline-check"><input type="checkbox" checked={!!userForm.isSpoc} onChange={e => setUserForm({ ...userForm, isSpoc: e.target.checked })} /> Designate as team SPOC</label>
          <div className="field-wide"><FormActions busy={busy} onCancel={() => setUserForm(null)} /></div>
        </form>
      </Card>}
      {teamForm && <Card title={teamForm.id ? "Edit team" : "Create team"}>
        <form className="module-form" onSubmit={saveTeam}>
          <Field label="Team name"><input required value={teamForm.name} onChange={e => setTeamForm({ ...teamForm, name: e.target.value })} /></Field>
          <Field label="Description"><input value={teamForm.description || ""} onChange={e => setTeamForm({ ...teamForm, description: e.target.value })} /></Field>
          <label className="inline-check"><input type="checkbox" checked={teamForm.criticalAdvisoryAccess === true} onChange={e => setTeamForm({ ...teamForm, criticalAdvisoryAccess: e.target.checked })} /> Enable Critical Advisory Management for this team</label>
          <small className="field-hint">When enabled, active members of this team can access Critical Advisory Management and view cases assigned to their team.</small>
          <div className="field-wide"><FormActions busy={busy} onCancel={() => setTeamForm(null)} /></div>
        </form>
      </Card>}
    </section>
  );
}


function CriticalAdvisoryPage({ user }) {
  const [items,setItems]=useState([]);
  const [inventoryStatus,setInventoryStatus]=useState(null);
  const [teams,setTeams]=useState([]);
  const [users,setUsers]=useState([]);
  const [searchTerm,setSearchTerm]=useState('');
  const [filterTeamId,setFilterTeamId]=useState('');
  const [filterStatus,setFilterStatus]=useState('All');
  const [reportedFrom,setReportedFrom]=useState('');
  const [reportedTo,setReportedTo]=useState('');
  const [reportedSort,setReportedSort]=useState('reported-desc');
  const [loading,setLoading]=useState(true);
  const [discovering,setDiscovering]=useState(false);
  const [error,setError]=useState('');
  const [notice,setNotice]=useState('');
  const [showConfiguration,setShowConfiguration]=useState(false);
  const [catalogProducts,setCatalogProducts]=useState([]);
  const [catalogName,setCatalogName]=useState('');
  const [editingCatalogId,setEditingCatalogId]=useState('');
  const [catalogBusy,setCatalogBusy]=useState(false);
  const [advisorySequence,setAdvisorySequence]=useState(null);
  const [sequenceInput,setSequenceInput]=useState('');
  const [sequenceBusy,setSequenceBusy]=useState(false);
  const [milestoneBusy,setMilestoneBusy]=useState('');
  const [manualSendConfirmed,setManualSendConfirmed]=useState(false);
  const [selectedCommunicationStepId,setSelectedCommunicationStepId]=useState('initial-notification');
  const [selectedCase,setSelectedCase]=useState(null);
  const [workflowTrack,setWorkflowTrack]=useState(null);
  const [workflowForm,setWorkflowForm]=useState({status:'Under Investigation',fixedVersion:'',fixedComponentVersion:'',affectedVersions:'',impactSummary:'',workaround:'',downloadLink:'',productName:'',restartVerification:'',validationEvidence:'',evidence:'',comments:''});
  const [emailDraft,setEmailDraft]=useState(null);
  const loadCatalog=useCallback(async()=>{try{const result=await api('/api/critical-advisory-products');setCatalogProducts(result.products||[]);}catch(requestError){setError('Unable to load Critical Advisory Product Management: '+shortError(requestError));}},[]);
  const loadAdvisorySequence=useCallback(async()=>{try{const result=await api('/api/critical-advisory-settings');setAdvisorySequence(result);setSequenceInput(String(result.lastIssuedNumber??0));}catch(requestError){setError('Unable to load advisory ID sequence: '+shortError(requestError));}},[]);
  useEffect(()=>{void loadCatalog();void loadAdvisorySequence();},[loadCatalog,loadAdvisorySequence]);
  async function saveAdvisorySequence(event){event.preventDefault();setSequenceBusy(true);setError('');try{const result=await api('/api/critical-advisory-settings',{method:'PUT',body:{lastIssuedNumber:Number(sequenceInput)}});setAdvisorySequence({...result,sequenceConfirmed:true});setNotice('Annual public advisory ID sequence confirmed. Next ID: '+result.nextAdvisoryId);}catch(requestError){setError(shortError(requestError));}finally{setSequenceBusy(false);}}
  async function updateMilestone(milestone,status){if(!selectedCase||!workflowTrack)return;setMilestoneBusy(milestone.id);setError('');try{const result=await api('/api/critical-advisories/'+selectedCase.id+'/workflow/milestone',{method:'POST',body:{deployment:workflowTrack.deployment,teamId:workflowTrack.teamId,milestoneId:milestone.id,status,notes:milestone.notes||''}});setSelectedCase(result.item);setWorkflowTrack(result.track);setNotice('TAT milestone updated: '+milestone.label);await load();}catch(requestError){setError(shortError(requestError));}finally{setMilestoneBusy('');}}
  async function saveCatalogProduct(event){event.preventDefault();if(!catalogName.trim())return;setCatalogBusy(true);setError('');try{await api(editingCatalogId?'/api/critical-advisory-products/'+encodeURIComponent(editingCatalogId):'/api/critical-advisory-products',{method:editingCatalogId?'PUT':'POST',body:{name:catalogName.trim()}});setCatalogName('');setEditingCatalogId('');setNotice('Critical Advisory product saved.');await loadCatalog();}catch(requestError){setError(shortError(requestError));}finally{setCatalogBusy(false);}}
  async function deactivateCatalogProduct(product){if(!window.confirm('Deactivate '+product.name+' from the Critical Advisory product catalogue?'))return;try{await api('/api/critical-advisory-products/'+encodeURIComponent(product.id),{method:'DELETE'});setNotice('Product deactivated. Existing advisory history is retained.');await loadCatalog();}catch(requestError){setError(shortError(requestError));}}
  function openWorkflow(item,track){if(!track)return;setSelectedCase(item);setWorkflowTrack(track);setWorkflowForm({status:track.status||'Under Investigation',fixedVersion:track.fixedVersion||'',fixedComponentVersion:track.fixedComponentVersion||'',affectedVersions:track.affectedVersions||'',impactSummary:track.impactSummary||'',workaround:track.workaround||'',downloadLink:track.downloadLink||'',productName:(track.products||[]).map(row=>row.product).find(Boolean)||'',restartVerification:'',validationEvidence:track.validationEvidence||'',evidence:'',comments:''});setManualSendConfirmed(false);const steps=track.communicationPlaybook?.steps||[];const nextStep=steps.find(row=>row.status!=='Completed')||steps[0];setSelectedCommunicationStepId(nextStep?.id||'initial-notification');setEmailDraft(nextStep?.draft||null);}
  async function updateWorkflowStage(){if(!selectedCase||!workflowTrack)return;try{const result=await api('/api/critical-advisories/'+selectedCase.id+'/workflow/stage',{method:'POST',body:{deployment:workflowTrack.deployment,teamId:workflowTrack.teamId,status:workflowForm.status,fixedVersion:workflowForm.fixedVersion,fixedComponentVersion:workflowForm.fixedComponentVersion,affectedVersions:workflowForm.affectedVersions,workaround:workflowForm.workaround,validationEvidence:workflowForm.validationEvidence,downloadLink:workflowForm.downloadLink,impactSummary:workflowForm.impactSummary}});setSelectedCase(result.item);setWorkflowTrack(result.track);setNotice('Deployment workflow stage updated.');await load();}catch(requestError){setError(shortError(requestError));}}
  async function generateOnPremDraft(){if(!selectedCase||!workflowTrack)return;try{const result=await api('/api/critical-advisories/'+selectedCase.id+'/workflow/email-draft',{method:'POST',body:{stepId:selectedCommunicationStepId,deployment:workflowTrack.deployment,teamId:workflowTrack.teamId,productName:workflowForm.productName,affectedVersions:workflowForm.affectedVersions,fixedVersion:workflowForm.fixedVersion,fixedComponentVersion:workflowForm.fixedComponentVersion,impactSummary:workflowForm.impactSummary,downloadLink:workflowForm.downloadLink,workaround:workflowForm.workaround,restartVerification:workflowForm.restartVerification,validationEvidence:workflowForm.validationEvidence}});setSelectedCase(result.item);setWorkflowTrack(result.track);setEmailDraft(result.track.communicationPlaybook?.steps?.find(row=>row.id===selectedCommunicationStepId)?.draft||null);setNotice('Email draft generated. No email was sent.');await load();}catch(requestError){setError(shortError(requestError));}}
  async function savePublicAdvisoryDraft(){if(!selectedCase||!workflowTrack||!selectedCase.playbookAdvisoryDraft)return;try{const draft=selectedCase.playbookAdvisoryDraft;const result=await api('/api/critical-advisories/'+selectedCase.id+'/workflow/public-draft',{method:'PUT',body:{deployment:workflowTrack.deployment,teamId:workflowTrack.teamId,shortenedDescription:draft.shortenedDescription,explanation:draft.explanation,issueDate:draft.issueDate,updatedOn:draft.updatedOn,affectedProductsVersions:draft.affectedProductsVersions,fixedVersion:draft.fixedVersion,customerAction:draft.customerAction,workaround:draft.workaround,reference:draft.reference}});setSelectedCase(result.item);setNotice('Public advisory draft edits saved. No publication or approval request was triggered.');await load();}catch(requestError){setError(shortError(requestError));}}
  async function saveEditedEmailDraft(){if(!selectedCase||!workflowTrack||!emailDraft)return;try{const result=await api('/api/critical-advisories/'+selectedCase.id+'/workflow/email-draft',{method:'PUT',body:{stepId:selectedCommunicationStepId,deployment:workflowTrack.deployment,teamId:workflowTrack.teamId,subject:emailDraft.subject,body:emailDraft.body}});setSelectedCase(result.item);setWorkflowTrack(result.track);setEmailDraft(result.track.communicationPlaybook?.steps?.find(row=>row.id===selectedCommunicationStepId)?.draft||null);setNotice('Email draft edits saved.');await load();}catch(requestError){setError(shortError(requestError));}}
  async function copyEmailDraft(){if(!emailDraft)return;try{await navigator.clipboard.writeText('Subject: '+(emailDraft.subject||'')+'\n\n'+(emailDraft.body||''));setNotice('Email draft copied to clipboard.');}catch{setError('Clipboard access is unavailable. Select and copy the email text manually.');}}
  async function markCommunicationComplete(){if(!selectedCase||!workflowTrack)return;try{const result=await api('/api/critical-advisories/'+selectedCase.id+'/workflow/communication',{method:'POST',body:{stepId:selectedCommunicationStepId,deployment:workflowTrack.deployment,teamId:workflowTrack.teamId,status:'Completed',manualSendConfirmed,evidence:workflowForm.evidence,comments:workflowForm.comments}});setSelectedCase(result.item);setWorkflowTrack(result.track);const steps=result.track.communicationPlaybook?.steps||[];const nextStep=steps.find(row=>row.status!=='Completed')||steps.find(row=>row.id===selectedCommunicationStepId);setSelectedCommunicationStepId(nextStep?.id||selectedCommunicationStepId);setEmailDraft(nextStep?.draft||null);setWorkflowForm(value=>({...value,evidence:'',comments:''}));setManualSendConfirmed(false);setNotice('Customer communication step marked complete. The next playbook step is selected.');await load();}catch(requestError){setError(shortError(requestError));}}

  const load=useCallback(async()=>{
    setLoading(true);setError('');
    try {
      // Check eligible inventory first; avoid querying case records when none exists.
      const status=await api('/api/critical-advisories/status');
      setInventoryStatus(status);
      if(!status.ready){
        setItems([]);
        setTeams([]);
        setUsers([]);
        setLoading(false);
        return;
      }
      const caseData=await api('/api/critical-advisories');
      setItems(Array.isArray(caseData.items)?caseData.items:[]);
    } catch(requestError) {
      const unavailable=requestError?.status===404||/API route not found/i.test(String(requestError?.message||''));
      setError(unavailable
        ?'Critical Advisory API route is unavailable (HTTP 404). This is not an inventory mismatch: the running deployment may not include the latest Critical Advisory routes. Verify the AIC deployment is using the latest main commit, then retry.'
        :'Unable to load critical advisory data: '+shortError(requestError));
      setLoading(false);
      return;
    }
    const supporting=await Promise.allSettled([api('/api/teams'),api('/api/assignees')]);
    if(supporting[0].status==='fulfilled')setTeams(Array.isArray(supporting[0].value.teams)?supporting[0].value.teams:[]);
    if(supporting[1].status==='fulfilled')setUsers(Array.isArray(supporting[1].value.users)?supporting[1].value.users:[]);
    const failed=supporting.filter(result=>result.status==='rejected');
    if(failed.length)setError('Critical cases loaded, but some supporting details could not be refreshed. Use Retry to reload them.');
    setLoading(false);
  },[]);

  useEffect(()=>{void load();},[load]);

  // One dashboard row per component: retain the CVE with the highest numeric CVSS.
  // When scores tie, prefer the most recently reported record for a deterministic representative.
  const highestCvssByComponent=[...items.reduce((groups,item)=>{
    const component=String(item.component||'').trim().toLowerCase().replace(/\s+/g,' ');
    const key=component||String(item.cve||item.id||'').trim().toLowerCase();
    const current=groups.get(key);
    const score=item.cvss===null||item.cvss===undefined||!Number.isFinite(Number(item.cvss))?-Infinity:Number(item.cvss);
    const currentScore=current?(current.cvss===null||current.cvss===undefined||!Number.isFinite(Number(current.cvss))?-Infinity:Number(current.cvss)):-Infinity;
    const reportedAt=new Date(item.reportedAt||item.t0At||item.createdAt||0).getTime()||0;
    const currentReportedAt=current?new Date(current.reportedAt||current.t0At||current.createdAt||0).getTime()||0:0;
    if(!current||score>currentScore||(score===currentScore&&reportedAt>currentReportedAt))groups.set(key,item);
    return groups;
  },new Map()).values()];
  const visibleItems=highestCvssByComponent.filter(item=>{const q=searchTerm.trim().toLowerCase();const matchesSearch=!q||[item.cve,item.component,item.title,...(item.products||[]).map(product=>product.product)].some(value=>String(value||'').toLowerCase().includes(q));const matchesTeam=!filterTeamId||(item.teamIds||[]).map(String).includes(String(filterTeamId))||String(item.teamId||'')===String(filterTeamId);const matchesStatus=filterStatus==='All'||item.status===filterStatus;const reported=new Date(item.reportedAt||item.t0At||item.createdAt||0);const day=Number.isNaN(reported.getTime())?'':reported.toLocaleDateString('en-CA');const matchesFrom=!reportedFrom||day>=reportedFrom;const matchesTo=!reportedTo||day<=reportedTo;return matchesSearch&&matchesTeam&&matchesStatus&&matchesFrom&&matchesTo;}).sort((a,b)=>{const da=new Date(a.reportedAt||a.t0At||a.createdAt||0).getTime()||0;const db=new Date(b.reportedAt||b.t0At||b.createdAt||0).getTime()||0;return reportedSort==='reported-asc'?da-db:db-da;});
  // Dashboard KPIs count distinct components, not CVE records. Keep individual CVE rows below for case-level work.
  const componentGroups=[...items.reduce((groups,item)=>{
    const component=String(item.component||'').trim().toLowerCase().replace(/\s+/g,' ');
    const key=component||String(item.cve||item.id||'').trim().toLowerCase();
    if(!groups.has(key))groups.set(key,[]);
    groups.get(key).push(item);
    return groups;
  },new Map()).values()];
  const isActive=item=>!['Closed','Not Applicable','Resolved'].includes(item.status);
  const activeComponents=componentGroups.filter(group=>group.some(isActive)).length;
  const awaiting=componentGroups.filter(group=>group.some(item=>['Impact assessment required','Under Investigation'].includes(item.status))).length;
  const resolved=componentGroups.filter(group=>group.every(item=>['Closed','Not Applicable','Resolved'].includes(item.status))).length;
  // "Highly exploited" is reserved for confirmed exploitation signals; EPSS/public exploit availability alone is not proof of exploitation.
  const highlyExploited=componentGroups.filter(group=>group.some(item=>item.kev===true||item.vendorExploited===true)).length;
  const highCvss=componentGroups.filter(group=>group.some(item=>item.cvss!==null&&item.cvss!==undefined&&Number(item.cvss)>=9)).length;
  const deploymentTracks=items.flatMap(item=>item.deploymentTracks||[]);
  const affectedDeployments=deploymentTracks.filter(track=>track.impactStatus==='Affected'||track.status==='Affected').length;
  const pendingEmails=deploymentTracks.filter(track=>track.deployment==='On-premise'&&(track.impactStatus==='Affected'||track.status==='Affected')&&track.communicationStatus!=='Completed').length;
  const overdueTAT=items.reduce((count,item)=>count+(item.milestones||[]).filter(step=>step.status==='Pending'&&step.dueAt&&new Date(step.dueAt).getTime()<Date.now()).length,0);
  const resolvedSaas=deploymentTracks.filter(track=>track.deployment==='SaaS'&&['Resolved','Resolved (Cloud)','Resolved (SaaS)'].includes(track.status)).length;

  async function discover() {
    if(inventoryStatus&&!inventoryStatus.ready){setNotice('No eligible SaaS or On-premise inventory is configured. Add an eligible component before discovery.');return;}
    setDiscovering(true);setError('');setNotice('');
    try {
      const result=await api('/api/critical-advisories/discover',{method:'POST',body:{}});
      setNotice('Scanned '+result.scanned+' feed advisory record(s): '+result.created+' new matched case(s), '+(result.updated||0)+' refreshed, '+result.existing+' already tracked, '+(result.unmatched||0)+' without an inventory match.');
      await load();
    } catch(requestError) { setError(shortError(requestError)); }
    finally { setDiscovering(false); }
  }


  const teamName=id=>teams.find(team=>String(team.id)===String(id))?.name||'Unassigned';
  const selectedPlaybookStep=(workflowTrack?.communicationPlaybook?.steps||[]).find(row=>row.id===selectedCommunicationStepId)||{};
  const communicationStepReadiness=(stepId)=>{
    if(!workflowTrack||workflowTrack.deployment!=='On-premise')return {ready:false,reason:'Customer communication is available only for the On-premises deployment track.'};
    const steps=workflowTrack.communicationPlaybook?.steps||[];
    const initialComplete=steps.find(row=>row.id==='initial-notification')?.status==='Completed';
    const fixComplete=steps.find(row=>row.id==='fix-availability')?.status==='Completed';
    const affected=['Affected','Confirmed used'].includes(workflowTrack.impactStatus)&&!['Resolved','Resolved (Cloud)','Resolved (SaaS)','Not Affected'].includes(workflowTrack.status);
    if(stepId==='initial-notification')return affected?{ready:true,reason:''}:{ready:false,reason:'Confirm that the On-premises deployment is affected before preparing the initial notification.'};
    if(stepId==='fix-availability')return initialComplete&&affected&&!!workflowTrack.fixedVersion?{ready:true,reason:''}:{ready:false,reason:!initialComplete?'Complete the initial customer notification first.':'Record a tested On-premises fixed product version first.'};
    if(stepId==='final-resolution')return fixComplete&&['Resolved','Resolved (Cloud)','Resolved (SaaS)'].includes(workflowTrack.status)&&!!workflowTrack.fixedVersion&&!!workflowTrack.validationEvidence?{ready:true,reason:''}:{ready:false,reason:!fixComplete?'Complete the fix-availability notification first.':'Resolve the On-premises track and record fixed-version validation evidence first.'};
    return {ready:false,reason:'Select a valid communication step.'};
  };
  const selectedCommunicationReadiness=communicationStepReadiness(selectedCommunicationStepId);

  const roleKey=String(user?.role||'').toLowerCase();
  const isSuperAdmin=roleKey==='superadmin';
  const isAdmin=roleKey==='admin'||isSuperAdmin;
  const allTracks=items.flatMap(item=>(item.deploymentTracks||[]).map(track=>({...track,cve:item.cve,caseId:item.id})));
  const activeCaseCount=items.filter(item=>!['Closed','Not Applicable','Resolved','Not Affected'].includes(item.status)).length;
  const resolvedCaseCount=items.filter(item=>['Closed','Resolved','Not Affected'].includes(item.status)).length;
  const unassignedTrackCount=allTracks.filter(track=>!track.assignedTo).length;
  const pendingAssessmentCount=items.filter(item=>['Impact assessment required','Under Investigation'].includes(item.status)).length;
  const onPremTracks=allTracks.filter(track=>track.deployment==='On-premise');
  const saasTracks=allTracks.filter(track=>track.deployment==='SaaS');
  const pendingCommunicationCount=onPremTracks.reduce((count,track)=>{const steps=track.communicationPlaybook?.steps||[];return count+(steps.length?steps.filter(step=>step.status!=='Completed').length:(track.communicationStatus==='Completed'?0:1));},0);
  const currentTeamIds=(user?.teamIds||[]).map(String);
  // The API already scopes Team users to their entitled teams; use those returned tracks as the authoritative work queue.
  const myTracks=isAdmin?allTracks:allTracks.filter(track=>!track.teamId||!currentTeamIds.length||currentTeamIds.includes(String(track.teamId))||String(track.assignedTo||'')===String(user?.id||''));
  const myCases=new Set(myTracks.map(track=>track.caseId));
  const myOverdueMilestones=items.filter(item=>myCases.has(item.id)).reduce((count,item)=>{const myDeployments=new Set(myTracks.filter(track=>track.caseId===item.id).map(track=>track.deployment));return count+(item.milestones||[]).filter(step=>step.status==='Pending'&&step.dueAt&&Date.parse(step.dueAt)<Date.now()&&(!step.deployment||myDeployments.has(step.deployment==='Cloud'?'SaaS':step.deployment))).length;},0);
  const actionRows=[
    ...items.flatMap(item=>(item.milestones||[]).filter(step=>step.status==='Pending'&&step.dueAt&&Date.parse(step.dueAt)<Date.now()&&(isAdmin||myTracks.some(track=>track.caseId===item.id&&(!step.deployment||track.deployment===(step.deployment==='Cloud'?'SaaS':step.deployment))))).map(step=>({id:item.id+'-'+step.id,cve:item.cve,action:step.label,owner:step.owner||'Unassigned',status:'Overdue'}))),
    ...allTracks.filter(track=>!track.assignedTo).map(track=>({id:track.caseId+'-'+track.id,cve:track.cve,action:track.deployment+' track needs an SPOC',owner:teamName(track.teamId),status:'Unassigned'})),
    ...onPremTracks.filter(track=>(track.communicationPlaybook?.steps||[]).some(step=>step.status!=='Completed')||(!track.communicationPlaybook&&track.communicationStatus!=='Completed')).map(track=>({id:track.caseId+'-communication-'+track.id,cve:track.cve,action:'Customer communication playbook pending',owner:teamName(track.teamId),status:'Pending'}))
  ].slice(0,12);


  return <section className="module-page critical-advisory-page">
    <PageHeading eyebrow="SECURITY RESPONSE" title="Critical Advisory Management"
      description="Manage advisories matched to explicitly eligible SaaS and On-premises inventory. The dedicated risk model prioritizes cases without controlling module eligibility."
      actions={<>{isSuperAdmin&&<button type="button" className="secondary-button" onClick={()=>setShowConfiguration(value=>!value)}>Configuration</button>}<button type="button" className="primary-button" onClick={discover} disabled={discovering||Boolean(inventoryStatus&&!inventoryStatus.ready)}>{discovering?'Scanning…':inventoryStatus&&!inventoryStatus.ready?'Awaiting eligible inventory':'Discover critical advisories'}</button></>} />
    <ModuleError error={error} retry={load}/>
    {notice&&<div className="success-banner" role="status">{notice}</div>}
    {showConfiguration&&isSuperAdmin&&<Card title="Critical Advisory Configuration · Product Management" description="Maintain product names used in advisory and customer communication drafts. This catalogue is separate from Product Inventory.">
      <form className="module-form" onSubmit={saveCatalogProduct}><Field label="Product name"><input value={catalogName} onChange={event=>setCatalogName(event.target.value)} placeholder="Enter product name" maxLength={160} required/></Field><div className="field-wide"><button className="primary-button" type="submit" disabled={catalogBusy||!catalogName.trim()}>{catalogBusy?'Saving…':editingCatalogId?'Save product':'Add product'}</button></div></form>
      <DataTable empty="No Critical Advisory products configured." columns={[{key:'name',label:'Product name'},{key:'actions',label:'Actions',render:product=><><button type="button" className="text-button" onClick={()=>{setEditingCatalogId(product.id);setCatalogName(product.name);}}>Edit</button><button type="button" className="text-button danger-text" onClick={()=>deactivateCatalogProduct(product)}>Deactivate</button></>}]} rows={catalogProducts}/>
    </Card>}
    {showConfiguration&&isSuperAdmin&&<Card title="Public advisory ID sequence" description="Confirm the last number already issued this year. Threavise will allocate the next number only after this setting is saved.">
      <form className="module-form" onSubmit={saveAdvisorySequence}>
        <div className="details-grid field-wide"><div><span>Year</span><strong>{advisorySequence?.year||'—'}</strong></div><div><span>Sequence status</span><StatusTag value={advisorySequence?.sequenceConfirmed?'Confirmed':'Confirmation required'}/></div><div><span>Next advisory ID</span><strong>{advisorySequence?.nextAdvisoryId||'—'}</strong></div></div>
        <Field label="Last issued number for this year"><input type="number" min="0" max="9999" step="1" value={sequenceInput} onChange={event=>setSequenceInput(event.target.value)} required/></Field>
        <div className="field-wide"><button type="submit" className="primary-button" disabled={sequenceBusy||sequenceInput===''||!Number.isInteger(Number(sequenceInput))}>{sequenceBusy?'Saving…':'Confirm annual sequence'}</button></div>
        <p className="module-muted">Enter 0 only if no advisory IDs have previously been issued this year. Existing IDs are checked to prevent the counter moving backwards.</p>
      </form>
    </Card>}
    {selectedCase&&workflowTrack&&<Card title={'Advisory workflow · '+selectedCase.cve} description="SaaS remediation and On-premises customer communication are managed independently.">
      <div className="module-tabs legacy-module-tabs" role="tablist" aria-label="Deployment tracks">{(selectedCase.deploymentTracks||[]).map(track=><button key={track.id||track.deployment+'-'+track.teamId} type="button" className={workflowTrack.id===track.id?'active':''} onClick={()=>openWorkflow(selectedCase,track)}>{track.deployment} · {track.status||'Under Investigation'}</button>)}</div>
      <div className="module-form">
        <Field label="Advisory lifecycle stage"><select value={workflowForm.status} onChange={event=>setWorkflowForm({...workflowForm,status:event.target.value})}>{['Under Investigation','Affected','Not Affected',...(workflowTrack.deployment==='SaaS'?['Resolved (Cloud)']:['Fix Available (On-premise)']),'Resolved'].map(value=><option key={value}>{value}</option>)}</select></Field>
        <Field label="Affected versions"><input value={workflowForm.affectedVersions} onChange={event=>setWorkflowForm({...workflowForm,affectedVersions:event.target.value})}/></Field>
        <Field label="Fixed component version (if required)"><input value={workflowForm.fixedComponentVersion} onChange={event=>setWorkflowForm({...workflowForm,fixedComponentVersion:event.target.value})}/></Field><Field label="Fixed version"><input value={workflowForm.fixedVersion} onChange={event=>setWorkflowForm({...workflowForm,fixedVersion:event.target.value})}/></Field>
        <Field label="Workaround"><input value={workflowForm.workaround} onChange={event=>setWorkflowForm({...workflowForm,workaround:event.target.value})}/></Field>
        {workflowTrack.deployment==='On-premise'&&<Field label="Remediation validation evidence (required before final resolution email)" wide><textarea rows={2} value={workflowForm.validationEvidence} onChange={event=>setWorkflowForm({...workflowForm,validationEvidence:event.target.value})}/></Field>}
        <div className="field-wide"><button type="button" className="primary-button" onClick={updateWorkflowStage}>Save deployment stage</button></div>
      </div>
      {workflowTrack.deployment==='On-premise'&&<section className="critical-communication-playbook">
        <div className="critical-playbook-heading"><div><h3>Customer communication playbook</h3><p>Three separate customer emails for the On-premises track. Threavise prepares drafts; the assigned user sends them manually.</p></div><StatusTag value={(workflowTrack.communicationPlaybook?.steps||[]).every(step=>step.status==='Completed')?'Completed':(workflowTrack.communicationPlaybook?.steps||[]).some(step=>step.status==='Completed')?'In Progress':'Not Started'}/></div>
        <div className="critical-playbook-steps">
          {[
            {id:'initial-notification',label:'1. Initial security advisory notification',hint:'Available after On-premises impact is confirmed.'},
            {id:'fix-availability',label:'2. Fix / patch availability notification',hint:'Requires Step 1 completion and a tested fixed version.'},
            {id:'final-resolution',label:'3. Final resolution notification',hint:'Requires Step 2 completion, resolved status and validation evidence.'}
          ].map((definition,index)=>{
            const step=(workflowTrack.communicationPlaybook?.steps||[]).find(row=>row.id===definition.id)||{};
            const priorComplete=index===0||((workflowTrack.communicationPlaybook?.steps||[]).find(row=>row.id===['initial-notification','fix-availability'][index-1])?.status==='Completed');
            const ready=index===0
              ? ['Affected','Confirmed used'].includes(workflowTrack.impactStatus)&&!['Resolved','Resolved (Cloud)','Resolved (SaaS)','Not Affected'].includes(workflowTrack.status)
              : index===1
                ? priorComplete&&!!workflowTrack.fixedVersion&&['Affected','Confirmed used'].includes(workflowTrack.impactStatus)
                : priorComplete&&['Resolved','Resolved (Cloud)','Resolved (SaaS)'].includes(workflowTrack.status)&&!!workflowTrack.fixedVersion&&!!(workflowTrack.validationEvidence||workflowForm.validationEvidence);
            const status=step.status==='Completed'?'Completed':step.draft?'Draft Ready':ready?'Draft Required':'Not Started';
            return <button type="button" key={definition.id} className={'critical-playbook-step'+(selectedCommunicationStepId===definition.id?' active':'')} onClick={()=>{setSelectedCommunicationStepId(definition.id);setEmailDraft(step.draft||null);setWorkflowForm(value=>({...value,evidence:step.evidence||'',comments:step.comments||''}));setManualSendConfirmed(false);}}>
              <span className="critical-playbook-step-number">{index+1}</span><span className="critical-playbook-step-copy"><strong>{definition.label}</strong><small>{definition.hint}</small></span><StatusTag value={status}/>
            </button>;
          })}
        </div>
        <div className="module-form critical-communication-inputs">
          <Field label="Product"><select value={workflowForm.productName} onChange={event=>setWorkflowForm({...workflowForm,productName:event.target.value})}><option value="">Select product</option>{catalogProducts.map(product=><option key={product.id} value={product.name}>{product.name}</option>)}</select></Field>
          <Field label="Affected versions"><input value={workflowForm.affectedVersions} onChange={event=>setWorkflowForm({...workflowForm,affectedVersions:event.target.value})}/></Field>
          {selectedCommunicationStepId!=='initial-notification'&&<><Field label="Fixed product version"><input value={workflowForm.fixedVersion} onChange={event=>setWorkflowForm({...workflowForm,fixedVersion:event.target.value})}/></Field><Field label="Fixed component version (if applicable)"><input value={workflowForm.fixedComponentVersion} onChange={event=>setWorkflowForm({...workflowForm,fixedComponentVersion:event.target.value})}/></Field><Field label="Download / release notes link"><input value={workflowForm.downloadLink} onChange={event=>setWorkflowForm({...workflowForm,downloadLink:event.target.value})}/></Field></>}
          <Field label="Impact summary"><input value={workflowForm.impactSummary} onChange={event=>setWorkflowForm({...workflowForm,impactSummary:event.target.value})}/></Field>
          <Field label="Workaround / customer guidance"><input value={workflowForm.workaround} onChange={event=>setWorkflowForm({...workflowForm,workaround:event.target.value})}/></Field>
          {selectedCommunicationStepId==='final-resolution'&&<Field label="Remediation validation evidence" wide><textarea rows={2} value={workflowForm.validationEvidence} onChange={event=>setWorkflowForm({...workflowForm,validationEvidence:event.target.value})}/></Field>}
          <div className="field-wide"><button type="button" className="primary-button" onClick={generateOnPremDraft} disabled={!selectedCommunicationReadiness.ready||!workflowForm.productName.trim()||selectedPlaybookStep.status==='Completed'}>Generate {selectedCommunicationStepId==='initial-notification'?'initial notification':selectedCommunicationStepId==='fix-availability'?'fix availability email':'final resolution email'}</button></div>
          {!selectedCommunicationReadiness.ready&&<p className="subtle-note field-wide">{selectedCommunicationReadiness.reason}</p>}
          {selectedPlaybookStep.status==='Completed'&&<p className="success-banner field-wide">This email step is completed. Its draft and send evidence are retained and cannot be overwritten.</p>}
        </div>
        {emailDraft&&<div className="critical-email-editor">
          <div className="critical-email-editor-heading"><div><strong>{emailDraft.subject||'Customer email draft'}</strong><small>Draft prepared {dateLabel(emailDraft.draftedAt||emailDraft.updatedAt)} · {emailDraft.draftedBy||'Assigned user'}</small></div><StatusTag value={emailDraft.status||'Draft Ready'}/></div>
          <p><strong>To:</strong> {emailDraft.toGuidance||'On-premises customer contacts'} · <strong>Bcc:</strong> {emailDraft.bccGuidance||'Use Bcc for customer recipients'}</p>
          <Field label="Email subject"><input value={emailDraft.subject||''} onChange={event=>setEmailDraft({...emailDraft,subject:event.target.value})}/></Field>
          <Field label="Email body"><textarea rows={13} value={emailDraft.body||''} onChange={event=>setEmailDraft({...emailDraft,body:event.target.value})}/></Field>
          <div className="table-actions"><button type="button" className="primary-button" onClick={saveEditedEmailDraft}>Save draft edits</button><button type="button" className="secondary-button" onClick={copyEmailDraft}>Copy email</button></div>
          {selectedPlaybookStep.status==='Completed'&&<div className="success-banner">Manually sent by {selectedPlaybookStep.sentBy||'user'} on {dateLabel(selectedPlaybookStep.sentAt)}. Evidence: {selectedPlaybookStep.evidence||'—'}</div>}
          {selectedPlaybookStep.status!=='Completed'&&<div className="module-form"><Field label="Send evidence / ticket reference"><input value={workflowForm.evidence} onChange={event=>setWorkflowForm({...workflowForm,evidence:event.target.value})}/></Field><Field label="Communication notes"><input value={workflowForm.comments} onChange={event=>setWorkflowForm({...workflowForm,comments:event.target.value})}/></Field><label className="inline-check field-wide"><input type="checkbox" checked={manualSendConfirmed} onChange={event=>setManualSendConfirmed(event.target.checked)}/> I confirm that I manually sent this email using the approved external channel.</label><div className="field-wide"><button type="button" className="primary-button" onClick={markCommunicationComplete} disabled={!manualSendConfirmed||!workflowForm.evidence.trim()}>Mark this email as sent and completed</button></div></div>}
        </div>}
        <p className="module-muted">No email is sent by Threavise. Each step has its own draft, status, sender, sent date and evidence. Later steps remain unavailable until their prerequisites are met.</p>
      </section>}
      {selectedCase.playbookAdvisoryDraft&&<Card title={'Public advisory draft · '+selectedCase.playbookAdvisoryDraft.status} description="Draft content only. No automatic publishing or approval request is performed.">
        <p><strong>Advisory ID:</strong> {selectedCase.playbookAdvisoryDraft.advisoryId}</p>
        <div className="module-form">
          <Field label="Shortened description"><input value={selectedCase.playbookAdvisoryDraft.shortenedDescription||''} onChange={event=>setSelectedCase({...selectedCase,playbookAdvisoryDraft:{...selectedCase.playbookAdvisoryDraft,shortenedDescription:event.target.value}})}/></Field>
          <Field label="Issue date"><input value={selectedCase.playbookAdvisoryDraft.issueDate||''} onChange={event=>setSelectedCase({...selectedCase,playbookAdvisoryDraft:{...selectedCase.playbookAdvisoryDraft,issueDate:event.target.value}})}/></Field>
          <Field label="Updated on"><input value={selectedCase.playbookAdvisoryDraft.updatedOn||''} onChange={event=>setSelectedCase({...selectedCase,playbookAdvisoryDraft:{...selectedCase.playbookAdvisoryDraft,updatedOn:event.target.value}})}/></Field>
          <Field label="Explanation"><textarea rows={4} value={selectedCase.playbookAdvisoryDraft.explanation||''} onChange={event=>setSelectedCase({...selectedCase,playbookAdvisoryDraft:{...selectedCase.playbookAdvisoryDraft,explanation:event.target.value}})}/></Field>
          <Field label="Affected products and versions"><input value={selectedCase.playbookAdvisoryDraft.affectedProductsVersions||''} onChange={event=>setSelectedCase({...selectedCase,playbookAdvisoryDraft:{...selectedCase.playbookAdvisoryDraft,affectedProductsVersions:event.target.value}})}/></Field>
          <Field label="Fixed version"><input value={selectedCase.playbookAdvisoryDraft.fixedVersion||''} onChange={event=>setSelectedCase({...selectedCase,playbookAdvisoryDraft:{...selectedCase.playbookAdvisoryDraft,fixedVersion:event.target.value}})}/></Field>
          <Field label="Customer action"><textarea rows={2} value={selectedCase.playbookAdvisoryDraft.customerAction||''} onChange={event=>setSelectedCase({...selectedCase,playbookAdvisoryDraft:{...selectedCase.playbookAdvisoryDraft,customerAction:event.target.value}})}/></Field>
          <Field label="Workaround"><textarea rows={2} value={selectedCase.playbookAdvisoryDraft.workaround||''} onChange={event=>setSelectedCase({...selectedCase,playbookAdvisoryDraft:{...selectedCase.playbookAdvisoryDraft,workaround:event.target.value}})}/></Field>
          <Field label="Reference"><input value={selectedCase.playbookAdvisoryDraft.reference||''} onChange={event=>setSelectedCase({...selectedCase,playbookAdvisoryDraft:{...selectedCase.playbookAdvisoryDraft,reference:event.target.value}})}/></Field>
          <div className="field-wide"><button type="button" className="primary-button" onClick={savePublicAdvisoryDraft}>Save public advisory draft</button></div>
        </div>
        <p><strong>Severity:</strong> {selectedCase.playbookAdvisoryDraft.severity} · <strong>Contact:</strong> {selectedCase.playbookAdvisoryDraft.contact}</p>
        <p><strong>Stage 1 target (T0 + 6 hours):</strong> {dateLabel(selectedCase.playbookAdvisoryDraft.stage1DueAt)} · {selectedCase.playbookAdvisoryDraft.stage1TATStatus}</p>
      </Card>}
      <Card title="TAT milestone tracking" description="Milestones are calculated from normalized T0 and retain completion actor, timestamp and notes.">
        <DataTable empty="No TAT milestones are configured for this case." columns={[
          {key:'label',label:'Milestone',render:row=><><strong>{row.label}</strong><div className="table-sub">Owner: {row.owner}</div></>},
          {key:'dueAt',label:'Target',render:row=>dateLabel(row.dueAt)},
          {key:'status',label:'Status',render:row=><StatusTag value={row.status==='Pending'&&new Date(row.dueAt).getTime()<Date.now()?'Overdue':row.status}/>},
          {key:'completedAt',label:'Completed',render:row=>row.completedAt?dateLabel(row.completedAt)+' · '+(row.completedBy||''):'—'},
          {key:'actions',label:'Update',render:row=><div className="table-actions"><button type="button" className="text-button" disabled={!!milestoneBusy} onClick={()=>updateMilestone(row,'Completed')}>Complete</button><button type="button" className="text-button" disabled={!!milestoneBusy} onClick={()=>updateMilestone(row,'Blocked')}>Block</button><button type="button" className="text-button" disabled={!!milestoneBusy} onClick={()=>updateMilestone(row,'Pending')}>Reset</button></div>}
        ]} rows={(selectedCase.milestones||[]).filter(step=>!step.deployment||(step.deployment==='Cloud'&&workflowTrack.deployment==='SaaS')||(step.deployment==='On-premise'&&workflowTrack.deployment==='On-premise'))}/>
      </Card>
      <Card title="Workflow activity history" description="Recorded ownership, advisory stage, draft and communication actions.">
        <DataTable empty="No workflow activity recorded yet." columns={[
          {key:'type',label:'Action'},
          {key:'message',label:'Details'},
          {key:'actor',label:'Updated by'},
          {key:'createdAt',label:'Date',render:event=>dateLabel(event.createdAt)}
        ]} rows={selectedCase.events||[]}/>
      </Card>
      <button type="button" className="text-button" onClick={()=>{setSelectedCase(null);setWorkflowTrack(null);setEmailDraft(null);}}>Close workflow</button>
    </Card>}
    <section className="critical-role-dashboard">
      <div className="critical-dashboard-intro"><div><span className="eyebrow">CRITICAL ADVISORY OPERATIONS</span><h2>{isSuperAdmin?'Organization-wide oversight':isAdmin?'Operational management':'My team workspace'}</h2><p>{isSuperAdmin?'Monitor all teams, deployment tracks, risk exposure and communication completion.':isAdmin?'Prioritize assessments, ownership, TAT deadlines and customer communication work.':'Work through the critical advisory cases and deployment tasks assigned to your team.'}</p></div><StatusTag value={isSuperAdmin?'Super Admin':isAdmin?'Admin':'Team user'}/></div>
      <div className="critical-summary-grid">
        {isSuperAdmin?<>
          <div className="critical-summary-card"><span>Total advisory cases</span><strong>{items.length}</strong></div>
          <div className="critical-summary-card"><span>Active cases</span><strong>{activeCaseCount}</strong></div>
          <div className="critical-summary-card"><span>SaaS tracks</span><strong>{saasTracks.length}</strong></div>
          <div className="critical-summary-card"><span>On-premises tracks</span><strong>{onPremTracks.length}</strong></div>
          <div className="critical-summary-card"><span>TAT overdue</span><strong>{overdueTAT}</strong></div>
          <div className="critical-summary-card"><span>Emails pending</span><strong>{pendingCommunicationCount}</strong></div>
          <div className="critical-summary-card"><span>Resolved cases</span><strong>{resolvedCaseCount}</strong></div>
          <div className="critical-summary-card"><span>Highly exploited components</span><strong>{highlyExploited}</strong></div>
        </>:isAdmin?<>
          <div className="critical-summary-card"><span>Active cases</span><strong>{activeCaseCount}</strong></div>
          <div className="critical-summary-card"><span>Awaiting assessment</span><strong>{pendingAssessmentCount}</strong></div>
          <div className="critical-summary-card"><span>Unassigned tracks</span><strong>{unassignedTrackCount}</strong></div>
          <div className="critical-summary-card"><span>TAT overdue</span><strong>{overdueTAT}</strong></div>
          <div className="critical-summary-card"><span>Customer emails pending</span><strong>{pendingCommunicationCount}</strong></div>
          <div className="critical-summary-card"><span>Resolved cases</span><strong>{resolvedCaseCount}</strong></div>
        </>:<>
          <div className="critical-summary-card"><span>My assigned cases</span><strong>{myCases.size}</strong></div>
          <div className="critical-summary-card"><span>My active tracks</span><strong>{myTracks.filter(track=>!['Resolved','Resolved (Cloud)','Resolved (SaaS)','Not Affected'].includes(track.status)).length}</strong></div>
          <div className="critical-summary-card"><span>My overdue milestones</span><strong>{myOverdueMilestones}</strong></div>
          <div className="critical-summary-card"><span>My On-premises tracks</span><strong>{myTracks.filter(track=>track.deployment==='On-premise').length}</strong></div>
          <div className="critical-summary-card"><span>My pending communications</span><strong>{myTracks.filter(track=>track.deployment==='On-premise'&&track.communicationStatus!=='Completed').length}</strong></div>
          <div className="critical-summary-card"><span>Resolved cases</span><strong>{resolvedCaseCount}</strong></div>
        </>}
      </div>
      <div className="critical-dashboard-lower">
        <Card title={isSuperAdmin?'Organization attention centre':isAdmin?'Operational action queue':'My pending actions'} description="Items that need ownership, an update or follow-up.">
          <DataTable empty="No pending critical advisory actions." columns={[
            {key:'cve',label:'Advisory'},
            {key:'action',label:'Required action'},
            {key:'owner',label:'Owner / team'},
            {key:'status',label:'Status',render:row=><StatusTag value={row.status}/>}
          ]} rows={actionRows}/>
        </Card>
        {isSuperAdmin||isAdmin?<Card title="Deployment and risk snapshot" description="Deployment track counts and risk indicators for this Critical Advisory workspace.">
          <div className="critical-dashboard-snapshot"><div><span>SaaS affected / active</span><strong>{saasTracks.filter(track=>!['Resolved','Resolved (Cloud)','Resolved (SaaS)','Not Affected'].includes(track.status)).length}</strong></div><div><span>On-premises affected / active</span><strong>{onPremTracks.filter(track=>!['Resolved','Resolved (Cloud)','Resolved (SaaS)','Not Affected'].includes(track.status)).length}</strong></div><div><span>Highly exploited components</span><strong>{highlyExploited}</strong></div><div><span>High CVSS components (≥ 9.0)</span><strong>{highCvss}</strong></div></div>
        </Card>:<Card title="My assigned cases" description="Cases visible to your assigned team.">
          <DataTable empty="No cases are currently assigned to your team." columns={[{key:'cve',label:'Advisory'},{key:'component',label:'Component'},{key:'status',label:'Case status',render:row=><StatusTag value={row.status}/>}]} rows={items.filter(item=>myCases.has(item.id)).slice(0,8)}/>
        </Card>}
      </div>
    </section>
    <p className="module-description">Dashboard rows are deduplicated by component: only the CVE with the highest CVSS score is shown for each component. All underlying CVE case records remain stored; this dashboard view displays only the highest-scoring record per component. “Highly exploited” requires confirmed exploitation (CISA KEV or vendor confirmation); EPSS and public exploit availability are not treated as proof of exploitation.</p>

    <p className="module-description">Cases are created automatically when a threat-feed advisory matches eligible SaaS or On-premise inventory and meets the configured reported-severity and CVSS threshold. Team and SPOC ownership comes from inventory.</p>
    {inventoryStatus&&!inventoryStatus.ready&&<div className="module-empty" role="status">No eligible inventory components found. Add a component with deployment type SaaS, On-premise or Both to enable Critical Advisory Management. Components marked None remain in Product Inventory but are excluded here.</div>}
    {inventoryStatus&&inventoryStatus.ready&&items.length===0&&<div className="module-empty" role="status">{inventoryStatus.feedAdvisoryCount===0?'Eligible inventory is present, but the normal threat-feed collection currently contains no advisory records. Check the Threat Intelligence feed refresh status.':'Found '+inventoryStatus.eligibleInventoryCount+' eligible inventory component(s) and '+inventoryStatus.feedAdvisoryCount+' feed advisory record(s), but no matching critical cases are available. Check component names / aliases against the normal threat-feed records, then use Discover critical advisories to compare them.'}</div>}

    <Card title="Critical Component Impact" description="Impacted components matched to eligible SaaS and On-premise inventory. One row per component, showing its highest-CVSS CVE.">
      <div className="critical-case-filters">
        <Field label="Search CVE / component / product"><input value={searchTerm} onChange={e=>setSearchTerm(e.target.value)} placeholder="Search critical cases"/></Field>
        <Field label="Team"><select value={filterTeamId} onChange={e=>setFilterTeamId(e.target.value)}><option value="">All teams</option>{teams.map(team=><option key={team.id} value={team.id}>{team.name}</option>)}</select></Field>
        <Field label="Case status"><select value={filterStatus} onChange={e=>setFilterStatus(e.target.value)}><option>All</option>{['Impact assessment required','Open','Under Investigation','Affected','Not Affected','Partially Affected','Partially Resolved','Resolved','Resolved (SaaS)','Fix Available (On-premise)','Customer action required (On-premise)','Not Applicable','Closed'].map(status=><option key={status}>{status}</option>)}</select></Field>
        <Field label="Reported from"><input type="date" value={reportedFrom} max={reportedTo||undefined} onChange={e=>setReportedFrom(e.target.value)}/></Field>
        <Field label="Reported to"><input type="date" value={reportedTo} min={reportedFrom||undefined} onChange={e=>setReportedTo(e.target.value)}/></Field>
        <Field label="Sort by reported date"><select value={reportedSort} onChange={e=>setReportedSort(e.target.value)}><option value="reported-desc">Newest first</option><option value="reported-asc">Oldest first</option></select></Field>
        {(reportedFrom||reportedTo||reportedSort!=='reported-desc')&&<button type="button" className="text-button" onClick={()=>{setReportedFrom('');setReportedTo('');setReportedSort('reported-desc');}}>Clear date filters</button>}
      </div>
      {loading?<ModuleLoading label="Loading critical advisory cases…"/>:<DataTable empty={items.length?"No critical cases match these filters.":inventoryStatus&&!inventoryStatus.ready?"No eligible inventory components are configured.":"Eligible inventory exists, but no feed advisory currently matches it."}
        columns={[
          {key:'cve',label:'CVE / Advisory',render:item=>item.sourceUrl?<a className="critical-case-link" href={item.sourceUrl} target="_blank" rel="noopener noreferrer" title="Open the original advisory source">{item.cve}</a>:<span title="No source URL was supplied by the advisory feed">{item.cve}</span>},
          {key:'component',label:'Component'},
          {key:'reportedAt',label:'Reported date',render:item=>dateLabel(item.reportedAt||item.t0At||item.createdAt).split(',')[0]},
          {key:'cvss',label:'CVSS',render:item=>item.cvss==null?'—':<strong>{Number(item.cvss).toFixed(1)}</strong>},
          {key:'riskIndicators',label:'Risk indicators',render:item=><span className="critical-risk-indicators">{(item.kev===true||item.vendorExploited===true)&&<StatusTag value="Highly Exploited"/>}{item.cvss!==null&&item.cvss!==undefined&&Number(item.cvss)>=9&&<StatusTag value="High CVSS"/>}{!(item.kev===true||item.vendorExploited===true)&&!(item.cvss!==null&&item.cvss!==undefined&&Number(item.cvss)>=9)&&<span className="module-muted">—</span>}</span>},
          {key:'epss',label:'EPSS',render:item=>item.epss==null?'—':(Number(item.epss)*100).toFixed(1)+'%'},
          {key:'teamId',label:'Team',render:item=>(item.teamIds||[]).map(teamName).join(', ')||teamName(item.teamId)},
          {key:'assignedTo',label:'Assigned SPOC',render:item=>(item.deploymentTracks||[]).map(track=>{const person=users.find(row=>String(row.id)===String(track.assignedTo));return person?.displayName||person?.username||'';}).filter(Boolean).join(', ')||'Unassigned'},
          {key:'deployment',label:'Deployment'},
          {key:'cloudStatus',label:'SaaS status',render:item=>item.saasStatus||item.cloudStatus||'Not in scope'},
          {key:'onPremStatus',label:'On-premise status',render:item=>item.onPremStatus||'Not in scope'},
          {key:'status',label:'Case status',render:item=><StatusTag value={item.status}/>},
          {key:'workflow',label:'Workflow',render:item=><button type='button' className='text-button' onClick={()=>openWorkflow(item,(item.deploymentTracks||[])[0])} disabled={!(item.deploymentTracks||[]).length}>Open workflow</button>},
        ]} rows={visibleItems}/>}
    </Card>

  </section>;
}


function HistoricalAdvisoryCleanupPage() {
  const [dateFrom, setDateFrom] = useState("");
  const [dateTo, setDateTo] = useState("");
  const [preview, setPreview] = useState(null);
  const [confirmation, setConfirmation] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [retentionEnabled, setRetentionEnabled] = useState(false);
  const [retentionDays, setRetentionDays] = useState("10");
  const [retentionPreview, setRetentionPreview] = useState(null);
  const [retentionStatus, setRetentionStatus] = useState(null);

  useEffect(() => {
    let active = true;
    api("/api/admin/advisory-cleanup/retention-settings").then(result => {
      if (!active) return;
      setRetentionEnabled(result.config?.enabled === true);
      setRetentionDays(String(result.config?.retentionDays || 10));
      setRetentionStatus(result.config || null);
    }).catch(requestError => { if (active) setError(shortError(requestError)); });
    return () => { active = false; };
  }, []);

  const validRange = dateFrom && dateTo && dateFrom <= dateTo;
  const loadPreview = async () => {
    if (!validRange) { setError("Select a valid date range."); return; }
    setBusy(true); setError(""); setNotice(""); setPreview(null); setConfirmation("");
    try {
      const result = await api("/api/admin/advisory-cleanup/preview", { method: "POST", body: { dateFrom, dateTo } });
      setPreview(result.preview || null);
    } catch (requestError) { setError(shortError(requestError)); }
    finally { setBusy(false); }
  };
  const saveRetention = async () => {
    setBusy(true); setError(""); setNotice("");
    try {
      const result = await api("/api/admin/advisory-cleanup/retention-settings", {
        method: "POST", body: { enabled: retentionEnabled, retentionDays: Number(retentionDays) }
      });
      setRetentionStatus(result.config || null);
      setNotice(retentionEnabled ? "Automatic cleanup enabled. The first run is scheduled shortly, then daily." : "Automatic cleanup disabled.");
    } catch (requestError) { setError(shortError(requestError)); }
    finally { setBusy(false); }
  };
  const previewRetention = async () => {
    setBusy(true); setError(""); setRetentionPreview(null);
    try {
      const result = await api("/api/admin/advisory-cleanup/retention-preview", {
        method: "POST", body: { retentionDays: Number(retentionDays) }
      });
      setRetentionPreview(result.preview || null);
    } catch (requestError) { setError(shortError(requestError)); }
    finally { setBusy(false); }
  };
  const deleteEligible = async () => {
    if (confirmation !== "DELETE" || !preview?.eligible) return;
    setBusy(true); setError(""); setNotice("");
    try {
      const result = await api("/api/admin/advisory-cleanup/delete", { method: "POST", body: { dateFrom, dateTo, confirmation } });
      setNotice(result.deleted + " unlinked advisory records deleted. " + result.protected + " linked records were preserved.");
      setPreview(null); setConfirmation("");
    } catch (requestError) { setError(shortError(requestError)); }
    finally { setBusy(false); }
  };

  return <section className="legacy-module-page">
    <PageHeading eyebrow="SUPER ADMINISTRATION" title="Historical Advisory Cleanup"
      description="Manage historical advisory feed retention. Findings and operational history are protected." />
    <ModuleError error={error} />
    {notice && <div className="success-banner" role="status">{notice}</div>}
    <Card title="Automatic advisory retention" description="Automatically remove only unlinked advisory feed records older than the selected retention period. The job runs daily.">
      <div className="module-form-grid">
        <Field label="Automatic cleanup">
          <select value={retentionEnabled ? "enabled" : "disabled"} onChange={event => setRetentionEnabled(event.target.value === "enabled")}>
            <option value="disabled">Disabled (recommended default)</option>
            <option value="enabled">Enabled</option>
          </select>
        </Field>
        <Field label="Keep advisory records for">
          <select value={retentionDays} onChange={event => { setRetentionDays(event.target.value); setRetentionPreview(null); }}>
            <option value="10">10 days</option>
            <option value="15">15 days</option>
            <option value="30">30 days</option>
            <option value="60">60 days</option>
            <option value="90">90 days</option>
            <option value="180">180 days</option>
            <option value="365">365 days</option>
          </select>
        </Field>
      </div>
      <div className="module-form-actions">
        <button type="button" className="secondary-button" onClick={previewRetention} disabled={busy}>Preview automatic cleanup</button>
        <button type="button" className="primary-button" onClick={saveRetention} disabled={busy}>{busy ? "Saving…" : "Save retention settings"}</button>
      </div>
      {retentionPreview && <div className="legacy-kpi-grid">
        <article className="legacy-kpi-card"><label>Eligible unlinked records</label><strong>{Number(retentionPreview.eligible || 0).toLocaleString()}</strong></article>
        <article className="legacy-kpi-card"><label>Protected linked records</label><strong>{Number(retentionPreview.protected || 0).toLocaleString()}</strong></article>
        <article className="legacy-kpi-card"><label>Missing first-seen date (preserved)</label><strong>{Number(retentionPreview.missingFirstSeenAt || 0).toLocaleString()}</strong></article>
      </div>}
      <div className="warning-banner">Automatic deletion is disabled until a Super Admin enables it. Records without first-seen timestamps are preserved. Linked findings—including closed findings—are never deleted.</div>
      {retentionStatus?.lastRunAt && <p>Last run: {new Date(retentionStatus.lastRunAt).toLocaleString()} {retentionStatus.lastRunSummary ? " · " + Number(retentionStatus.lastRunSummary.deleted || 0).toLocaleString() + " deleted" : ""}</p>}
      {retentionStatus?.nextRunAt && <p>Next scheduled run: {new Date(retentionStatus.nextRunAt).toLocaleString()}</p>}
    </Card>
    <Card title="Manual cleanup by date range" description="Only advisory records dated within this inclusive range are considered. Records without a reliable date are preserved.">
      <div className="module-form-grid">
        <Field label="From date"><input type="date" value={dateFrom} onChange={event => { setDateFrom(event.target.value); setPreview(null); }} /></Field>
        <Field label="To date"><input type="date" value={dateTo} onChange={event => { setDateTo(event.target.value); setPreview(null); }} /></Field>
      </div>
      <div className="module-form-actions">
        <button type="button" className="primary-button" onClick={loadPreview} disabled={!validRange || busy}>{busy ? "Processing…" : "Preview records"}</button>
      </div>
    </Card>
    {preview && <Card title="Manual cleanup preview" description={"Inclusive date range: " + preview.from + " to " + preview.to}>
      <div className="legacy-kpi-grid">
        <article className="legacy-kpi-card"><label>Records in range</label><strong>{Number(preview.totalInRange || 0).toLocaleString()}</strong></article>
        <article className="legacy-kpi-card"><label>Eligible for deletion</label><strong>{Number(preview.eligible || 0).toLocaleString()}</strong></article>
        <article className="legacy-kpi-card"><label>Protected linked records</label><strong>{Number(preview.protected || 0).toLocaleString()}</strong></article>
        <article className="legacy-kpi-card"><label>Missing date (preserved)</label><strong>{Number(preview.missingDate || 0).toLocaleString()}</strong></article>
      </div>
      <div className="warning-banner">Deletion permanently removes only eligible advisory feed records. Any advisory linked to an impact finding is protected, including closed findings. Inventory, remediation and audit history are not deleted.</div>
      {preview.eligible > 0 ? <>
        <Field label='Type DELETE to confirm'>
          <input value={confirmation} onChange={event => setConfirmation(event.target.value)} placeholder="DELETE" autoComplete="off" />
        </Field>
        <div className="module-form-actions">
          <button type="button" className="danger-button" onClick={deleteEligible} disabled={busy || confirmation !== "DELETE"}>{busy ? "Deleting…" : "Delete eligible advisories"}</button>
        </div>
      </> : <p>No unlinked advisory records are eligible for deletion in this date range.</p>}
    </Card>}
  </section>;
}
