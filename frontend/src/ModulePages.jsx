import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "./api.js";

const ELEVATED = ["admin", "superadmin"];
const EDIT_ROLES = ["admin", "superadmin", "analyst"];
const RESULT_STATUSES = ["Open", "Acknowledged", "In Progress", "Patch Applied", "Patched", "Validation Pending", "Not Affected", "Accepted risk", "False positive", "N/A"];

function elevated(user) {
  return ELEVATED.includes(String(user?.role || "").toLowerCase());
}
function canEdit(user) {
  return EDIT_ROLES.includes(String(user?.role || "").toLowerCase());
}
function dateLabel(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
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
    case "products": return <ProductsPage user={user} />;
    case "inventory": return <InventoryPage user={user} />;
    case "feeds": return admin ? <ThreatIntelligencePage user={user} section="feeds" /> : <EmptyRows>Administrator access is required for Threat Intelligence.</EmptyRows>;
    case "sources": return admin ? <ThreatIntelligencePage user={user} section="sources" /> : <EmptyRows>Administrator access is required for Source Catalog.</EmptyRows>;
    case "priority": return admin ? <ThreatIntelligencePage user={user} section="priority" /> : <EmptyRows>Administrator access is required for Risk Prioritization.</EmptyRows>;
    case "results": return <ImpactResultsPage user={user} />;
    case "remediation": return <RemediationPage user={user} section="remediation" />;
    case "notifications": return admin ? <RemediationPage user={user} section="notifications" /> : <EmptyRows>Administrator access is required for Notifications &amp; Reminders.</EmptyRows>;
    case "teams": return admin ? <AdministrationPage user={user} initialTab="teams" /> : <EmptyRows>Administrator access is required for Team Management.</EmptyRows>;
    case "users": return admin ? <AdministrationPage user={user} initialTab="users" /> : <EmptyRows>Administrator access is required for User Management.</EmptyRows>;
    case "configurations": return superAdmin ? <AdministrationPage user={user} initialTab="settings" /> : <EmptyRows>Super Admin access is required for Configurations.</EmptyRows>;
    case "reports": return admin ? <ReportsPage user={user} /> : <EmptyRows>Administrator access is required for Reports.</EmptyRows>;
    default: return <EmptyRows>This module is not available.</EmptyRows>;
  }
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

  const load = useCallback(async () => {
    setLoading(true); setError("");
    try { setData(await api("/api/products")); }
    catch (requestError) { setError(shortError(requestError)); }
    finally { setLoading(false); }
  }, []);
  useEffect(() => { load(); }, [load]);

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
  const [form, setForm] = useState({ productId: "", component: "", version: "", usedFor: "", environment: "" });
  const [upload, setUpload] = useState({ productId: "", file: null });
  const [uploadBusy, setUploadBusy] = useState(false);
  const [uploadKey, setUploadKey] = useState(0);
  const writable = canEdit(user);

  const load = useCallback(async () => {
    setLoading(true); setError("");
    try {
      const qs = queryString({ page, pageSize: 50, q: search, teamId: teamFilter, productId: productFilter });
      setData(await api("/api/inventory-items?" + qs));
    } catch (requestError) { setError(shortError(requestError)); }
    finally { setLoading(false); }
  }, [page, search, teamFilter, productFilter]);
  useEffect(() => { load(); }, [load]);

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
    setForm({ productId: product, component: item?.component || "", version: item?.version || "", usedFor: item?.usedFor || "", environment: item?.environment || "" });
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
  async function downloadTemplate() {
    try {
      const response = await fetch("/api/inventory-template", { headers: { authorization: "Bearer " + window.localStorage.getItem("tas_token") } });
      if (!response.ok) throw new Error("Could not download the inventory template.");
      const blob = await response.blob(), url = URL.createObjectURL(blob);
      const link = document.createElement("a"); link.href = url; link.download = "product-inventory-template.csv"; link.click(); URL.revokeObjectURL(url);
    } catch (requestError) { setError(shortError(requestError)); }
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
          <div className="field-wide inline-upload-actions"><span className="table-sub">Expected columns: Component, Version, UsedFor, Environment · Maximum 10 MB per upload</span><div><button className="secondary-button" type="button" onClick={downloadTemplate}>Download CSV template</button><button className="primary-button" type="submit" disabled={uploadBusy}>{uploadBusy ? "Uploading…" : "Upload and analyze"}</button></div></div>
        </form>
      </Card>}
      <Card title="Inventory records" description={data.total.toLocaleString() + " component(s) · database pagination · 50 per page"}
        actions={<form className="inline-search" onSubmit={e => { e.preventDefault(); setPage(1); setSearch(searchInput.trim()); }}><select aria-label="Filter team" value={teamFilter} onChange={e => { setPage(1); setTeamFilter(e.target.value); }}><option value="">All teams</option>{data.teams.map(team => <option key={team.id} value={team.id}>{team.name}</option>)}</select><select aria-label="Filter product" value={productFilter} onChange={e => { setPage(1); setProductFilter(e.target.value); }}><option value="">All products</option>{data.products.map(product => <option key={product.id} value={product.id}>{product.name}</option>)}</select><input aria-label="Search inventory" placeholder="Search product or component" value={searchInput} onChange={e => setSearchInput(e.target.value)} /><button type="submit" className="secondary-button">Search</button></form>}>
        {loading ? <ModuleLoading label="Loading inventory…" /> : <DataTable columns={[
          { key: "product", label: "Product" },
          { key: "component", label: "Component", render: row => <><strong>{row.component}</strong><div className="table-sub">{row.usedFor || "—"}</div></> },
          { key: "version", label: "Version" },
          { key: "environment", label: "Environment" },
          { key: "analysisStatus", label: "Impact analysis", render: row => <StatusTag value={row.analysisStatus || "Not run"} /> },
          { key: "updatedAt", label: "Updated", render: row => dateLabel(row.updatedAt) },
          { key: "actions", label: "Actions", render: row => writable ? <div className="table-actions"><button className="text-button" type="button" onClick={() => startEdit(row)}>Edit</button><button className="text-button danger-text" type="button" onClick={() => remove(row)}>Remove</button></div> : "Read only" }
        ]} rows={data.inventory} empty="No inventory components match this search." />}
        <div className="pagination-row"><span>Page {data.page || page} of {pageCount} · {data.total.toLocaleString()} records</span><div><button className="secondary-button" type="button" disabled={page <= 1 || loading} onClick={() => setPage(value => Math.max(1, value - 1))}>Previous</button><button className="secondary-button" type="button" disabled={page >= pageCount || loading} onClick={() => setPage(value => Math.min(pageCount, value + 1))}>Next</button></div></div>
      </Card>
      {editing && <Card title={editing === "new" ? "Add inventory component" : "Edit inventory component"} description="Product team and SPOC ownership are applied by the backend.">
        <form className="module-form" onSubmit={save}>
          <Field label="Product"><select required value={form.productId} onChange={e => setForm({ ...form, productId: e.target.value })}><option value="">Select product</option>{data.products.filter(p => p.status !== "Inactive").map(p => <option key={p.id} value={p.id}>{p.name}</option>)}</select></Field>
          <Field label="Component name"><input required value={form.component} onChange={e => setForm({ ...form, component: e.target.value })} /></Field>
          <Field label="Version"><input value={form.version} onChange={e => setForm({ ...form, version: e.target.value })} /></Field>
          <Field label="Used for"><input value={form.usedFor} onChange={e => setForm({ ...form, usedFor: e.target.value })} /></Field>
          <Field label="Environment"><input placeholder="Production, UAT, Development…" value={form.environment} onChange={e => setForm({ ...form, environment: e.target.value })} /></Field>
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
  const [schedule, setSchedule] = useState({ autoRefresh: false, refreshMinutes: 60 });
  const [status, setStatus] = useState({});
  const [epss, setEpss] = useState(null);
  const [priorityRules, setPriorityRules] = useState({ critical: { cvss: 9 }, high: { cvss: 7 }, medium: { cvss: 4 }, low: { cvss: 0.1 }, epssThreshold: 0.1 });
  const [notifyPriorities, setNotifyPriorities] = useState(["Critical", "High"]);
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
          setSchedule({ autoRefresh: !!scheduleValue.autoRefresh, refreshMinutes: Number(scheduleValue.refreshMinutes) || 60, lastRun: scheduleValue.lastRun, nextRun: scheduleValue.nextRun });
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
        const rules = await api("/api/priority-rules");
        setPriorityRules(rules?.priorityRules || { critical: { cvss: 9 }, high: { cvss: 7 }, medium: { cvss: 4 }, low: { cvss: 0.1 }, epssThreshold: 0.1 });
        setNotifyPriorities(rules?.notifyPriorities || ["Critical", "High"]);
      }
    } catch (requestError) { setError(shortError(requestError)); }
    finally { setLoading(false); }
  }, [admin, isFeeds, isSources, isPriority]);
  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    if (!isFeeds || !status?.running) return undefined;
    const timer = window.setInterval(async () => {
      if (document.visibilityState !== "visible") return;
      try { setStatus(await api("/api/feeds/status")); } catch { /* keep the last known refresh state */ }
    }, 5000);
    return () => window.clearInterval(timer);
  }, [isFeeds, status?.running]);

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
      const result = await api("/api/feeds/test-rss", { method: "POST", body: { url: sourceForm.listingUrl || sourceForm.url, listingUrl: sourceForm.listingUrl, type: sourceForm.type, parser: sourceForm.parser } });
      setNotice("Source test completed: " + result.recordsFound + " record(s) detected.");
    } catch (requestError) { setError(shortError(requestError)); }
  }

  const pageHeading = isSources
    ? { eyebrow: "INTELLIGENCE OPERATIONS", title: "Source Catalog", description: "Manage integrated and custom advisory sources, and review source refresh history." }
    : isPriority
      ? { eyebrow: "RISK GOVERNANCE", title: "Risk Prioritization", description: "Configure CVSS and EPSS thresholds and the priorities that trigger notification workflows." }
      : { eyebrow: "THREAT FEED OPERATIONS", title: "Threat Intelligence", description: "Monitor threat source health, feed refresh activity, and daily FIRST EPSS synchronization." };

  return (
    <section className={"feed-module feed-module-" + section}>
      <PageHeading eyebrow={pageHeading.eyebrow} title={pageHeading.title} description={pageHeading.description}
        actions={isFeeds ? <button className="primary-button" type="button" onClick={refreshFeeds} disabled={busy || !canEdit(user)}>{busy ? "Starting…" : "↻ Refresh all feeds"}</button> : isSources ? <div className="heading-actions"><button className="secondary-button" type="button" onClick={load}>↻ Refresh catalog</button><button className="primary-button" type="button" onClick={() => setSourceForm({ name: "", type: "RSS / Atom", url: "", listingUrl: "", parser: "generic-rss", intervalMinutes: 30, enabled: true })}>+ Add custom source</button></div> : null} />
      <ModuleError error={error} retry={load} />
      {notice && <div className="success-notice">{notice}<button type="button" onClick={() => setNotice("")}>Dismiss</button></div>}

      {isFeeds && <>
        <div className="metric-grid module-metrics">
          <MetricCardModule title="Refresh status" value={status.running ? "Running" : status.lastError ? "Needs attention" : "Idle"} detail={status.phase || status.lastStatus || "No refresh currently running"} />
          <MetricCardModule title="New advisories" value={status.lastResult?.added ?? 0} detail="Added in the latest completed refresh" />
          <MetricCardModule title="Updated advisories" value={status.lastResult?.updated ?? 0} detail="Updated in the latest completed refresh" />
          <MetricCardModule title="Last completed" value={dateLabel(status.finishedAt || status.lastFinishedAt || schedule.lastRun)} detail={status.lastError || "Feed status reported by the backend"} />
        </div>
        {status.running && <div className="refresh-progress"><span className="loader" /><div><strong>Feed refresh in progress</strong><p>{status.phase || "Fetching advisory sources and updating EPSS scores."}</p></div></div>}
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

      {isPriority && admin && <Card title="Priority thresholds" description="CISA KEV always takes precedence and is classified Critical. EPSS at or above the configured threshold raises the priority of a vulnerability with exploitation likelihood evidence.">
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

function ImpactResultsPage({ user }) {
  const PAGE_SIZES = [10, 25, 50, 100, 200];
  const [result, setResult] = useState({ items: [], total: 0, page: 1, pageSize: 50 });
  const [search, setSearch] = useState("");
  const [query, setQuery] = useState("");
  const [verdict, setVerdict] = useState("");
  const [teamId, setTeamId] = useState("");
  const [sortValue, setSortValue] = useState("updated_at-desc");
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
    const qs = queryString({ q: query, verdict, teamId, page, pageSize, sort: parts[0], direction: parts[1] });
    setLoading(true);
    setError("");

    async function load() {
      try {
        const response = await api("/api/impact-results?" + qs, { signal: controller.signal });
        if (controller.signal.aborted || requestId !== requestSequence.current) return;
        const items = Array.isArray(response?.items) ? response.items : [];
        const total = Number.isFinite(Number(response?.total)) ? Number(response.total) : items.length;
        setResult({ ...response, items, total, page: Number(response?.page) || page, pageSize: Number(response?.pageSize) || pageSize });
        setDrafts(current => {
          const next = { ...current };
          for (const row of items) {
            if (!next[row.id]) next[row.id] = {
              status: row.status || "Open",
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
  }, [query, verdict, teamId, sortValue, page, pageSize, refreshKey]);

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
    if (["Patch Applied", "Patched", "Validation Pending"].includes(draft.status) && !String(draft.patchedVersion || "").trim()) {
      setError("Enter the patched version before submitting this remediation status.");
      return;
    }
    setBusyRowId(row.id);
    setError("");
    setNotice("");
    try {
      await api("/api/result", { method: "POST", body: {
        id: row.id, status: draft.status, notes: draft.notes, patchedVersion: draft.patchedVersion
      }});
      setNotice("Finding updated. Remediation history and the dashboard have been refreshed.");
      setDrafts(current => { const next = { ...current }; delete next[row.id]; return next; });
      setRefreshKey(value => value + 1);
    } catch (requestError) { setError(shortError(requestError)); }
    finally { setBusyRowId(""); }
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
  function findingDraft(row) {
    return drafts[row.id] || { status: row.status || "Open", patchedVersion: row.patchedVersion || "", notes: row.notes || "" };
  }

  const total = Number(result.total) || 0;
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
          <div><h2>Impact findings</h2><p>{total.toLocaleString()} finding(s) · CVSS, EPSS, CISA KEV and remediation tracking</p></div>
          <span className="impact-results-count">{total.toLocaleString()} total</span>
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
          <label><span>Sort by</span>
            <select value={sortValue} onChange={event => { setPage(1); setSortValue(event.target.value); }}>
              <option value="updated_at-desc">Default / Newest</option>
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

      <Card title="Findings register" description={loading ? "Retrieving the latest team-scoped findings…" : "Showing " + from.toLocaleString() + "–" + to.toLocaleString() + " of " + total.toLocaleString() + " findings"}>
        {loading ? <ModuleLoading label="Loading Impact Results…" /> : result.items.length ? (
          <div className="table-scroll impact-results-table-scroll">
            <table className="impact-results-table">
              <thead><tr>
                <th>CVE</th><th>Reported date</th><th>Source</th><th>Component</th><th>Product</th>
                <th>CVSS</th><th>EPSS</th><th>EPSS percentile</th><th>CISA KEV</th><th>Priority</th>
                <th>Matched item</th><th>Version check</th><th>Verdict</th><th>Details</th>
                <th>Assigned team</th><th>Assigned SPOC / assignee</th><th>Patch verification</th>
                <th>Patched version</th><th>Action status</th><th>Comment / update</th><th>Save</th>
              </tr></thead>
              <tbody>{result.items.map(row => {
                const draft = findingDraft(row);
                const availableStatuses = [...new Set([...RESULT_STATUSES, ...(row.status ? [row.status] : [])])];
                return (
                  <tr key={row.id}>
                    <td><strong className="cve-cell">{row.cve || row.advisoryId || "—"}</strong></td>
                    <td>{row.publishedDate ? dateLabel(row.publishedDate).split(",")[0] : "—"}</td>
                    <td>{row.source || "—"}</td><td>{row.component || "—"}</td><td><strong>{row.product || "—"}</strong></td>
                    <td className="numeric-cell">{row.cvss ?? "—"}</td><td className="numeric-cell">{percentLabel(row.epss)}</td>
                    <td className="numeric-cell">{percentLabel(row.epssPercentile)}</td><td><StatusTag value={kevLabel(row.kev)} /></td>
                    <td><StatusTag value={row.priority || "Unrated"} /></td><td>{row.matched || "—"}</td>
                    <td className="impact-version-check">{row.versionCheck || "—"}</td><td><StatusTag value={row.verdict || "Unknown"} /></td>
                    <td><button type="button" className="text-button" onClick={() => showDetails(row)}>View details</button></td>
                    <td>{teamLabel(row)}</td><td>{assigneeLabel(row)}</td>
                    <td><div>{row.patchVerificationStatus || "Not submitted"}</div><small className="impact-vendor-fixed">Vendor fixed: {row.fixed || "Unknown"}</small></td>
                    <td><input className="impact-inline-input" aria-label={"Patched version for " + (row.cve || row.id)} disabled={!writable} value={draft.patchedVersion} onChange={event => updateDraft(row, "patchedVersion", event.target.value)} placeholder="Patched version" /></td>
                    <td><select className="impact-inline-select" aria-label={"Remediation status for " + (row.cve || row.id)} disabled={!writable} value={draft.status} onChange={event => updateDraft(row, "status", event.target.value)}>
                      {availableStatuses.map(status => <option key={status} value={status} disabled={status === "Verified Patched"}>{status}</option>)}
                    </select></td>
                    <td><input className="impact-inline-input impact-notes-input" aria-label={"Remediation comment for " + (row.cve || row.id)} disabled={!writable} value={draft.notes} onChange={event => updateDraft(row, "notes", event.target.value)} placeholder="Add comment / progress" /></td>
                    <td>{writable ? <button type="button" className="primary-button impact-save-button" disabled={busyRowId === row.id} onClick={() => saveRow(row)}>{busyRowId === row.id ? "Saving…" : "Update"}</button> : <span className="read-only-label">Read only</span>}</td>
                  </tr>
                );
              })}</tbody>
            </table>
          </div>
        ) : <EmptyRows>{query || verdict || teamId ? "No impact results match the selected filters." : "No impact results are available yet. Add product components to the inventory and run an impact scan."}</EmptyRows>}
        <div className="pagination-row impact-pagination">
          <span>Showing {from.toLocaleString()}–{to.toLocaleString()} of {total.toLocaleString()} records · {pageSize} per page</span>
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
                {(selectedFinding.references || []).filter(reference => /^https?:\/\//i.test(reference?.url || "")).map((reference, index) => <p key={reference.url + index}><a href={reference.url} target="_blank" rel="noopener noreferrer">{reference.name || reference.url} ↗</a>{reference.tags?.length ? " · " + reference.tags.join(", ") : ""}</p>)}
              </div>
              <div className="impact-detail-wide"><span>Latest scan assessment</span><p>{selectedFinding.versionCheck || "—"}</p><StatusTag value={selectedFinding.verdict || "Unknown"} /></div>
              <div className="impact-detail-wide"><span>Remediation audit trail</span>
                {historyBusy ? <ModuleLoading label="Loading remediation history…" /> : historyError ? <div className="error-banner" role="alert">{historyError}</div> : historyItems.length ? <div className="impact-history-list">
                  {historyItems.map((item, index) => <article key={item.id || index}>
                    <div className="impact-history-top"><strong>{item.event || item.action || "Remediation update"}</strong><time>{item.changedAt ? dateLabel(item.changedAt) : "Time not recorded"}</time></div>
                    {(item.previousStatus || item.status) && <p><b>Status:</b> {item.previousStatus ? item.previousStatus + " → " : ""}{item.status || "Updated"}</p>}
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
    setHistoryFor(row); setHistoryItems([]); setHistoryBusy(true); setError("");
    try {
      const result = await api("/api/remediation/history?resultId=" + encodeURIComponent(row.id));
      setHistoryItems(result.items || []);
    } catch (requestError) { setError(shortError(requestError)); }
    finally { setHistoryBusy(false); }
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
        actions={<button className="secondary-button" type="button" onClick={() => setHistoryFor(null)}>Close</button>}>
        {historyBusy ? <ModuleLoading label="Loading audit history…" /> : historyItems.length ? <div className="audit-timeline">{historyItems.map((item, index) => <article className="audit-timeline-item" key={item.id || index}><div className="audit-timeline-marker" /><div className="audit-timeline-content"><div className="audit-timeline-head"><strong>{item.event || item.action || "Remediation update"}</strong><span>{dateLabel(item.changedAt || item.createdAt)}</span></div><p>{item.previousStatus || item.status ? "Status: " + (item.previousStatus ? item.previousStatus + " → " : "") + (item.status || "Updated") : "Recorded audit event"}</p>{(item.previousVersion !== undefined || item.newVersion !== undefined) && <p>Inventory version: {item.previousVersion || "—"} → {item.newVersion || "—"}</p>}{item.patchedVersion && <p>Patched version: {item.patchedVersion}</p>}<p>Updated by: {item.changedBy || "System"}{item.teamName ? " · " + item.teamName : ""}</p>{(item.comment || item.reason) && <p className="audit-comment">{item.comment || item.reason}</p>}</div></article>)}</div> : <EmptyRows>No audit events have been recorded for this finding.</EmptyRows>}
      </Card>}
      {!writable && <div className="subtle-note">Your current role is read-only for remediation updates.</div>}
    </section>
  );
}

function ReportsPage({ user }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [range, setRange] = useState("12");
  const [report, setReport] = useState("posture");
  const load = useCallback(async () => {
    setLoading(true); setError("");
    try { setData(await api("/api/reports/data")); }
    catch (requestError) { setError(shortError(requestError)); }
    finally { setLoading(false); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const rows = data?.results || [];
  const inventory = [...(data?.inventory || []), ...(data?.onPremInventory || [])];
  const snapshots = (data?.snapshots || []).slice().sort((a, b) => String(a.date).localeCompare(String(b.date)));
  const active = rows.filter(row => !["Verified Patched", "Not Affected", "Accepted risk", "False positive", "N/A"].includes(row.status));
  const critical = rows.filter(row => String(row.severity || "").toLowerCase() === "critical" || Number(row.cvss) >= 9).length;
  const high = rows.filter(row => String(row.severity || "").toLowerCase() === "high" || (Number(row.cvss) >= 7 && Number(row.cvss) < 9)).length;
  const complete = inventory.filter(row => (row.product || row.productId) && row.component && row.version && row.environment && row.teamId).length;
  const monthSnapshots = (() => {
    const cutoff = new Date(); cutoff.setMonth(cutoff.getMonth() - Number(range));
    const byMonth = new Map();
    snapshots.forEach(item => {
      const stamp = new Date(item.date);
      if (!item.date || Number.isNaN(stamp.getTime()) || stamp < cutoff) return;
      const key = stamp.getFullYear() + "-" + String(stamp.getMonth() + 1).padStart(2, "0");
      byMonth.set(key, item);
    });
    return [...byMonth.entries()].sort((a, b) => a[0].localeCompare(b[0])).map(([, item]) => item);
  })();

  function exportCsv() {
    if (!data) return;
    const table = report === "inventory"
      ? [["Product", "Component", "Version", "Environment", "Team", "Updated"], ...inventory.map(row => [row.product, row.component, row.version, row.environment, row.teamId, row.updatedAt])]
      : [["CVE", "Product", "Component", "Severity", "CVSS", "EPSS", "Verdict", "Status"], ...rows.map(row => [row.cve || row.advisoryId, row.product, row.component, row.severity, row.cvss, row.epss, row.verdict, row.status])];
    const csv = table.map(line => line.map(value => '"' + String(value ?? "").replace(/"/g, '""') + '"').join(",")).join("\r\n");
    const url = URL.createObjectURL(new Blob(["\uFEFF" + csv], { type: "text/csv;charset=utf-8" }));
    const link = document.createElement("a"); link.href = url; link.download = "Threavise_" + report + "_report.csv"; link.click(); URL.revokeObjectURL(url);
  }
  function exportExcel() {
    if (!data) return;
    const table = report === "inventory"
      ? [["Product", "Component", "Version", "Environment", "Team", "Updated"], ...inventory.map(row => [row.product, row.component, row.version, row.environment, row.teamId, row.updatedAt])]
      : [["CVE", "Product", "Component", "Severity", "CVSS", "EPSS", "Verdict", "Status"], ...rows.map(row => [row.cve || row.advisoryId, row.product, row.component, row.severity, row.cvss, row.epss, row.verdict, row.status])];
    const escapeXml = value => String(value ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
    const xml = '<?xml version="1.0"?>' +
      '<Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet" xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet">' +
      '<Worksheet ss:Name="Threavise Report"><Table>' +
      table.map(line => "<Row>" + line.map(value => "<Cell><Data ss:Type=\"String\">" + escapeXml(value) + "</Data></Cell>").join("") + "</Row>").join("") +
      "</Table></Worksheet></Workbook>";
    const url = URL.createObjectURL(new Blob([xml], { type: "application/vnd.ms-excel;charset=utf-8" }));
    const link = document.createElement("a"); link.href = url; link.download = "Threavise_" + report + "_report.xls"; link.click(); URL.revokeObjectURL(url);
  }

  return (
    <section>
      <PageHeading eyebrow="EXECUTIVE VISIBILITY" title="Reports" description="Security posture, inventory health and vulnerability trends from persisted application data."
        actions={<><button className="secondary-button" type="button" onClick={load}>↻ Refresh</button><button className="secondary-button" type="button" onClick={() => window.print()}>Print / Save PDF</button></>} />
      <ModuleError error={error} retry={load} />
      {data?.snapshotWarning && <div className="error-banner">Snapshot warning: {data.snapshotWarning}</div>}
      <div className="report-controls"><label>Report view<select value={report} onChange={e => setReport(e.target.value)}><option value="posture">Security posture</option><option value="inventory">Inventory health</option><option value="trends">Vulnerability trends</option></select></label><label>Historical window<select value={range} onChange={e => setRange(e.target.value)}><option value="3">3 months</option><option value="6">6 months</option><option value="12">12 months</option><option value="24">24 months</option></select></label><button className="secondary-button" type="button" onClick={exportCsv} disabled={!data}>Export CSV</button><button className="secondary-button" type="button" onClick={exportExcel} disabled={!data}>Export Excel</button></div>
      {loading ? <ModuleLoading label="Generating reports…" /> : <>
        <div className="metric-grid module-metrics">
          {report === "inventory" ? <>
            <MetricCardModule title="Total inventory" value={inventory.length.toLocaleString()} detail="Product and on-prem components" />
            <MetricCardModule title="Complete records" value={complete.toLocaleString()} detail="Required ownership and version fields present" />
            <MetricCardModule title="Incomplete records" value={(inventory.length - complete).toLocaleString()} detail="At least one required field missing" />
            <MetricCardModule title="Data completeness" value={(inventory.length ? Math.round(complete / inventory.length * 100) : 0) + "%"} detail="Completeness of recorded inventory" />
          </> : <>
            <MetricCardModule title="Tracked findings" value={rows.length.toLocaleString()} detail="Affected and verified-patched findings" />
            <MetricCardModule title="Open / actionable" value={active.length.toLocaleString()} detail="Excludes terminal statuses" />
            <MetricCardModule title="Critical" value={critical.toLocaleString()} detail="Severity Critical or CVSS ≥ 9" />
            <MetricCardModule title="High" value={high.toLocaleString()} detail="Severity High or CVSS 7–8.9" />
          </>}
        </div>
        {report === "trends" ? <Card title="Period-end history" description="Only recorded snapshots are shown. Historical values are not inferred where no snapshot exists.">
          <DataTable columns={[
            { key: "date", label: "Snapshot date" },
            { key: "totalFindings", label: "Total findings", render: row => row.metrics?.totalFindings ?? "Not available" },
            { key: "openFindings", label: "Open backlog", render: row => row.metrics?.openFindings ?? "Not available" },
            { key: "criticalFindings", label: "Critical", render: row => row.metrics?.criticalFindings ?? "Not available" },
            { key: "highFindings", label: "High", render: row => row.metrics?.highFindings ?? "Not available" },
            { key: "verifiedPatched", label: "Verified patched", render: row => row.metrics?.verifiedPatched ?? "Not available" }
          ]} rows={monthSnapshots} empty="No report snapshots exist for this historical window." />
        </Card> : report === "inventory" ? <>
          <Card title="Inventory coverage" description="Recent inventory records and their data completeness.">
            <DataTable columns={[
              { key: "product", label: "Product" }, { key: "component", label: "Component" }, { key: "version", label: "Version" },
              { key: "environment", label: "Environment" }, { key: "teamId", label: "Team ID" }, { key: "updatedAt", label: "Updated", render: row => dateLabel(row.updatedAt) }
            ]} rows={inventory.slice(0, 100)} empty="No inventory is available." />
          </Card>
          <Card title="Month-wise inventory health" description="Last available saved snapshot in each month; historical values are not inferred.">
            <DataTable columns={[
              { key: "date", label: "Snapshot date" },
              { key: "totalInventory", label: "Total inventory", render: row => row.metrics?.totalInventory ?? "Not available" },
              { key: "completeInventory", label: "Complete", render: row => row.metrics?.completeInventory ?? "Not available" },
              { key: "incompleteInventory", label: "Incomplete", render: row => row.metrics?.incompleteInventory ?? "Not available" },
              { key: "completenessPercent", label: "Completeness", render: row => row.metrics?.completenessPercent === undefined ? "Not available" : row.metrics.completenessPercent + "%" },
              { key: "duplicateRecords", label: "Potential duplicates", render: row => row.metrics?.duplicateRecords ?? "Not available" }
            ]} rows={monthSnapshots} empty="No monthly inventory snapshots exist for this period." />
          </Card>
        </> : <Card title="Latest actionable findings" description="Security posture view from current saved impact assessments.">
          <DataTable columns={[
            { key: "cve", label: "CVE", render: row => row.cve || row.advisoryId || "—" },
            { key: "product", label: "Product / component", render: row => <>{row.product || "—"}<div className="table-sub">{row.component || "—"}</div></> },
            { key: "severity", label: "Severity", render: row => <StatusTag value={row.severity || "Unrated"} /> },
            { key: "cvss", label: "CVSS" }, { key: "epss", label: "EPSS" },
            { key: "status", label: "Remediation", render: row => <StatusTag value={row.status || "Open"} /> }
          ]} rows={rows.slice(0, 100)} empty="No findings are available." />
        </Card>}
      </>}
      {data && <div className="subtle-note">Generated: {dateLabel(data.generatedAt)} · {snapshots.length} historical snapshot(s) available. {user.role} access.</div>}
    </section>
  );
}

function AdministrationPage({ user, initialTab = "users" }) {
  const [tab, setTab] = useState(initialTab);
  useEffect(() => { setTab(initialTab); }, [initialTab]);
  const [users, setUsers] = useState([]);
  const [teams, setTeams] = useState([]);
  const [auth, setAuth] = useState(null);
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

  const load = useCallback(async () => {
    setLoading(true); setError("");
    try {
      const requests = [api("/api/users")];
      if (superAdmin) requests.push(api("/api/admin/auth-config"));
      const values = await Promise.all(requests);
      setUsers(values[0]?.users || []); setTeams(values[0]?.teams || []);
      if (superAdmin) { setAuth(values[1]); setAuthForm(values[1]); }
    } catch (requestError) { setError(shortError(requestError)); }
    finally { setLoading(false); }
  }, [superAdmin]);
  useEffect(() => { load(); }, [load]);

  function editUser(item = null) {
    setUserForm(item ? { id: item.id, username: item.username || "", displayName: item.displayName || "", email: item.email || "", password: "", role: item.role || "analyst", teamId: item.teamIds?.[0] || "", active: item.active !== false, isSpoc: !!item.isSpoc } : { username: "", displayName: "", email: "", password: "", role: "analyst", teamId: "", active: true, isSpoc: false });
  }
  async function saveUser(event) {
    event.preventDefault(); setBusy(true); setError("");
    const body = { ...userForm, teamIds: userForm.teamId ? [userForm.teamId] : [] }; delete body.id; delete body.teamId;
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
  function editTeam(item = null) { setTeamForm(item ? { ...item } : { name: "", description: "" }); }
  async function saveTeam(event) {
    event.preventDefault(); setBusy(true); setError("");
    try {
      await api(teamForm.id ? "/api/teams/" + teamForm.id : "/api/teams", { method: teamForm.id ? "PUT" : "POST", body: { name: teamForm.name, description: teamForm.description } });
      setTeamForm(null); setNotice("Team saved."); await load();
    } catch (requestError) { setError(shortError(requestError)); }
    finally { setBusy(false); }
  }
  async function removeTeam(item) {
    if (!window.confirm("Remove team " + item.name + "? Membership and finding assignments will be cleared.")) return;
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
      <PageHeading eyebrow={initialTab === "settings" ? "PLATFORM CONFIGURATION" : "ACCESS CONTROL"} title={initialTab === "settings" ? "Configurations" : initialTab === "teams" ? "Team Management" : "User Management"} description={initialTab === "settings" ? "Manage database health, Google Workspace sign-on, and SMTP email delivery." : initialTab === "teams" ? "Create teams and maintain the team membership structure." : "Manage user accounts, roles, SPOCs, and team access."} />
      <ModuleError error={error} retry={load} />
      {notice && <div className="success-notice">{notice}<button type="button" onClick={() => setNotice("")}>Dismiss</button></div>}
      <div className="module-tabs" role="tablist">
        <button className={tab === "users" ? "active" : ""} onClick={() => setTab("users")} type="button">Users</button>
        <button className={tab === "teams" ? "active" : ""} onClick={() => setTab("teams")} type="button">Teams</button>
        {superAdmin && <button className={tab === "settings" ? "active" : ""} onClick={() => setTab("settings")} type="button">Authentication & Email</button>}
      </div>
      {tab === "users" && <Card title="User accounts" description="Roles and team membership determine application access."
        actions={<button className="primary-button" type="button" onClick={() => editUser()}>+ Add user</button>}>
        {loading ? <ModuleLoading /> : <DataTable columns={[
          { key: "username", label: "User", render: row => <><strong>{row.displayName || row.username}</strong><div className="table-sub">{row.username} · {row.email || "No email"}</div></> },
          { key: "role", label: "Role", render: row => <StatusTag value={row.role} /> },
          { key: "teams", label: "Teams", render: row => (row.teamIds || []).map(id => teams.find(team => team.id === id)?.name || id).join(", ") || "—" },
          { key: "active", label: "Status", render: row => <StatusTag value={row.active === false ? "Disabled" : "Active"} /> },
          { key: "actions", label: "Actions", render: row => <div className="table-actions"><button className="text-button" type="button" onClick={() => editUser(row)}>Edit</button><button className="text-button danger-text" type="button" onClick={() => removeUser(row)}>Remove</button></div> }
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
      {tab === "settings" && superAdmin && <>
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
          <Field label="Display name"><input value={userForm.displayName} onChange={e => setUserForm({ ...userForm, displayName: e.target.value })} /></Field>
          <Field label="Email"><input type="email" value={userForm.email} onChange={e => setUserForm({ ...userForm, email: e.target.value })} /></Field>
          <Field label="Password"><input type="password" minLength="10" required={!userForm.id} value={userForm.password} onChange={e => setUserForm({ ...userForm, password: e.target.value })} placeholder={userForm.id ? "Leave blank to keep current" : "Minimum 10 characters"} /></Field>
          <Field label="Role"><select value={userForm.role} onChange={e => setUserForm({ ...userForm, role: e.target.value })}>{(superAdmin ? ["superadmin", "admin", "analyst", "viewer"] : ["analyst", "viewer"]).map(role => <option key={role}>{role}</option>)}</select></Field>
          <Field label="Team"><select value={userForm.teamId} onChange={e => setUserForm({ ...userForm, teamId: e.target.value })}><option value="">No team</option>{teams.map(team => <option key={team.id} value={team.id}>{team.name}</option>)}</select></Field>
          <Field label="Account status"><select value={String(userForm.active)} onChange={e => setUserForm({ ...userForm, active: e.target.value === "true" })}><option value="true">Active</option><option value="false">Disabled</option></select></Field>
          <label className="inline-check"><input type="checkbox" checked={!!userForm.isSpoc} onChange={e => setUserForm({ ...userForm, isSpoc: e.target.checked })} /> Designate as team SPOC</label>
          <div className="field-wide"><FormActions busy={busy} onCancel={() => setUserForm(null)} /></div>
        </form>
      </Card>}
      {teamForm && <Card title={teamForm.id ? "Edit team" : "Create team"}>
        <form className="module-form" onSubmit={saveTeam}>
          <Field label="Team name"><input required value={teamForm.name} onChange={e => setTeamForm({ ...teamForm, name: e.target.value })} /></Field>
          <Field label="Description"><input value={teamForm.description || ""} onChange={e => setTeamForm({ ...teamForm, description: e.target.value })} /></Field>
          <div className="field-wide"><FormActions busy={busy} onCancel={() => setTeamForm(null)} /></div>
        </form>
      </Card>}
    </section>
  );
}
