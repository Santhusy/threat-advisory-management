import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, api, clearToken, saveToken } from "./api.js";
import ModulePage from "./ModulePages.jsx";

const NAV_ITEMS = [
  { id: "dashboard", label: "Dashboard", icon: "◫" },
  { id: "products", label: "Product Management", icon: "▦", admin: true },
  { id: "inventory", label: "Product Inventory", icon: "▤" },
  { id: "feeds", label: "Threat Intelligence", icon: "⌁" },
  { id: "results", label: "Impact Results", icon: "◎" },
  { id: "remediation", label: "Remediation", icon: "✓" },
  { id: "reports", label: "Reports", icon: "▥", admin: true },
  { id: "administration", label: "Administration", icon: "⚙", admin: true }
];

const EMPTY_SUMMARY = {
  advisories: 0,
  critical: 0,
  inventoryComponents: 0,
  impacted: 0,
  needsReview: 0,
  verifiedPatched: 0
};

function isElevated(user) {
  return ["admin", "superadmin"].includes(String(user?.role || "").toLowerCase());
}

function formatDate(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
}

function getInitials(user) {
  const source = user?.displayName || user?.username || "User";
  return source.split(/\s+/).slice(0, 2).map(part => part[0]).join("").toUpperCase();
}

export default function App() {
  const [user, setUser] = useState(null);
  const [setupRequired, setSetupRequired] = useState(false);
  const [googleSsoEnabled, setGoogleSsoEnabled] = useState(false);
  const [booting, setBooting] = useState(true);
  const [bootError, setBootError] = useState("");
  const [activePage, setActivePage] = useState("dashboard");
  const [dark, setDark] = useState(() => window.localStorage.getItem("tas_theme") === "dark");

  useEffect(() => {
    document.documentElement.dataset.theme = dark ? "dark" : "light";
    window.localStorage.setItem("tas_theme", dark ? "dark" : "light");
  }, [dark]);

  useEffect(() => {
    let cancelled = false;
    async function bootstrap() {
      try {
        const params = new URLSearchParams(window.location.search);
        const handoff = params.get("sso_code");
        if (handoff) {
          const exchange = await api("/api/sso/exchange", { method: "POST", body: { code: handoff } });
          saveToken(exchange.token);
          window.history.replaceState({}, "", window.location.pathname + window.location.hash);
        }

        const [setup, authConfig] = await Promise.all([
          api("/api/setup-status"),
          api("/api/auth/config").catch(() => ({}))
        ]);
        if (cancelled) return;
        setSetupRequired(!!setup.needsSetup);
        setGoogleSsoEnabled(!!authConfig.googleSsoEnabled);

        if (window.localStorage.getItem("tas_token")) {
          try {
            const identity = await api("/api/me");
            if (!cancelled) setUser(identity.user);
          } catch (error) {
            if (error instanceof ApiError && error.status === 401) {
              clearToken();
            } else if (!cancelled) {
              setBootError(error.message || "Unable to validate the saved session.");
            }
          }
        }
      } catch (error) {
        if (!cancelled) setBootError(error.message || "Application startup failed.");
      } finally {
        if (!cancelled) setBooting(false);
      }
    }
    bootstrap();
    return () => { cancelled = true; };
  }, []);

  const handleLogin = useCallback(async (credentials) => {
    const endpoint = setupRequired ? "/api/setup" : "/api/login";
    const result = await api(endpoint, { method: "POST", body: credentials });
    if (!result.token || !result.user?.id) {
      throw new Error("The server did not return a valid session and user profile.");
    }
    saveToken(result.token);
    setUser(result.user);
    setBootError("");
  }, [setupRequired]);

  const handleLogout = useCallback(async () => {
    try {
      if (window.localStorage.getItem("tas_token")) await api("/api/logout", { method: "POST", body: {} });
    } catch {
      // Local sign-out must still work if the server is temporarily unavailable.
    }
    clearToken();
    setUser(null);
    setActivePage("dashboard");
  }, []);

  if (booting) return <FullPageState title="Loading Threavise" detail="Checking your secure session…" />;
  if (!user) {
    return (
      <LoginPage
        setupRequired={setupRequired}
        googleSsoEnabled={googleSsoEnabled}
        initialError={bootError}
        onLogin={handleLogin}
      />
    );
  }

  return (
    <div className="app-shell">
      <Sidebar
        user={user}
        activePage={activePage}
        onNavigate={setActivePage}
        onLogout={handleLogout}
      />
      <main className="main-area">
        <header className="topbar">
          <div className="mobile-brand"><span className="brand-mark">T</span> Threavise</div>
          <div className="breadcrumb">Workspace <span>/</span> {NAV_ITEMS.find(item => item.id === activePage)?.label || "Dashboard"}</div>
          <div className="topbar-actions">
            <button className="icon-button" type="button" title={dark ? "Switch to light mode" : "Switch to dark mode"} onClick={() => setDark(value => !value)}>{dark ? "☀" : "☾"}</button>
            <div className="profile-chip"><span className="avatar">{getInitials(user)}</span><span>{user.displayName || user.username}</span></div>
          </div>
        </header>
        <div className="page-container">
          {activePage === "dashboard"
            ? <DashboardPage user={user} />
            : <ModulePage pageId={activePage} user={user} />}
        </div>
      </main>
    </div>
  );
}

function FullPageState({ title, detail }) {
  return <div className="full-page-state"><div className="brand-mark">T</div><h1>{title}</h1><p>{detail}</p><span className="loader" /></div>;
}

function LoginPage({ setupRequired, googleSsoEnabled, initialError, onLogin }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [setupToken, setSetupToken] = useState("");
  const [error, setError] = useState(initialError);
  const [busy, setBusy] = useState(false);

  async function forgotPassword() {
    const email = window.prompt("Enter your registered company email address:");
    if (!email) return;
    try {
      await api("/api/password/forgot", { method: "POST", body: { email: email.trim() } });
      const otp = window.prompt("Enter the six-digit OTP sent to your email:");
      if (!otp) return;
      const newPassword = window.prompt("Enter your new password (at least 10 characters):");
      if (!newPassword) return;
      const result = await api("/api/password/reset", { method: "POST", body: { email: email.trim(), otp: otp.trim(), newPassword } });
      window.alert(result.message || "Password reset successfully. Please sign in.");
    } catch (requestError) {
      setError(requestError.message || "Password recovery failed.");
    }
  }

  async function submit(event) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      await onLogin(setupRequired
        ? { username, password, setupToken }
        : { username, password });
    } catch (requestError) {
      setError(requestError.message || "Sign-in failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login-screen">
      <section className="login-card">
        <div className="login-brand"><span className="brand-mark">T</span><div><strong>Threavise</strong><small>SECURITY INTELLIGENCE</small></div></div>
        <div className="login-heading"><span className="eyebrow">{setupRequired ? "INITIAL CONFIGURATION" : "SECURE WORKSPACE"}</span><h1>{setupRequired ? "Create your administrator" : "Welcome back"}</h1><p>{setupRequired ? "Set up the first Super Admin account to secure your workspace." : "Sign in to continue to your security workspace."}</p></div>
        <form onSubmit={submit} className="login-form">
          {setupRequired && <label>One-time setup token<input type="password" value={setupToken} onChange={event => setSetupToken(event.target.value)} required autoComplete="off" /></label>}
          <label>Username<input value={username} onChange={event => setUsername(event.target.value)} required autoComplete="username" /></label>
          <label>Password<input type="password" value={password} onChange={event => setPassword(event.target.value)} required autoComplete={setupRequired ? "new-password" : "current-password"} /></label>
          {error && <div className="error-message" role="alert">{error}</div>}
          <button className="primary-button full-width" type="submit" disabled={busy}>{busy ? "Signing in…" : setupRequired ? "Create Super Admin" : "Sign in"}</button>
        </form>
        {!setupRequired && <button className="forgot-password" type="button" onClick={forgotPassword}>Forgot password?</button>}
        {googleSsoEnabled && !setupRequired && <><div className="separator"><span>or</span></div><a className="secondary-button full-width" href="/auth/google?returnTo=/react/">Continue with Google Workspace</a></>}
        <div className="login-footer">Threavise · Security Intelligence</div>
      </section>
      <div className="login-ambient ambient-one" /><div className="login-ambient ambient-two" />
    </div>
  );
}

function Sidebar({ user, activePage, onNavigate, onLogout }) {
  const visibleItems = NAV_ITEMS.filter(item => !item.admin || isElevated(user));
  return (
    <aside className="sidebar">
      <div className="sidebar-brand"><span className="brand-mark">T</span><div><strong>Threavise</strong><small>SECURITY INTELLIGENCE</small></div></div>
      <div className="workspace-label">WORKSPACE</div>
      <nav className="primary-nav" aria-label="Primary navigation">
        {visibleItems.map(item => (
          <button key={item.id} type="button" className={activePage === item.id ? "nav-item active" : "nav-item"} onClick={() => onNavigate(item.id)}>
            <span className="nav-icon">{item.icon}</span><span>{item.label}</span>
          </button>
        ))}
      </nav>
      <div className="sidebar-bottom">
        <div className="sidebar-user"><span className="avatar">{getInitials(user)}</span><div><strong>{user.displayName || user.username}</strong><small>{user.role}</small></div></div>
        <button type="button" className="logout-button" onClick={onLogout}>Sign out <span>↗</span></button>
        <a className="legacy-link" href="/">Open current workspace ↗</a>
      </div>
    </aside>
  );
}

function DashboardPage({ user }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [lastUpdated, setLastUpdated] = useState(null);
  const busy = useRef(false);

  const load = useCallback(async (signal) => {
    if (busy.current || document.visibilityState === "hidden") return;
    busy.current = true;
    setError("");
    try {
      const result = await api("/api/dashboard-summary", { signal });
      setData(result);
      setLastUpdated(new Date());
    } catch (requestError) {
      if (requestError?.name !== "AbortError") setError(requestError.message || "Dashboard could not be loaded.");
    } finally {
      busy.current = false;
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    load(controller.signal);
    const interval = window.setInterval(() => {
      if (document.visibilityState === "visible") load();
    }, 60000);
    const onVisibility = () => {
      if (document.visibilityState === "visible") load();
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      controller.abort();
      window.clearInterval(interval);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [load]);

  const summary = data?.summary || EMPTY_SUMMARY;
  const findings = data?.recentResults || [];

  return (
    <section className="dashboard-page">
      <div className="page-heading">
        <div><span className="eyebrow">OVERVIEW</span><h1>Good to see you, {user.displayName || user.username}</h1><p>Here is the latest view of your security posture.</p></div>
        <div className="heading-actions"><span className="updated-label">{lastUpdated ? "Updated " + lastUpdated.toLocaleTimeString() : "Awaiting data"}</span><button className="secondary-button compact" type="button" onClick={() => load()} disabled={loading}>↻ Refresh</button></div>
      </div>
      {error && <div className="error-banner" role="alert">{error}<button type="button" onClick={() => load()}>Retry</button></div>}
      {loading && !data ? <DashboardSkeleton /> : (
        <>
          <div className="metric-grid">
            <MetricCard label="Advisories monitored" value={summary.advisories} hint="Across enabled threat sources" icon="⌁" />
            <MetricCard label="Critical advisories" value={summary.critical} hint="Critical severity or CVSS ≥ 9" icon="!" tone="critical" />
            <MetricCard label="Inventory components" value={summary.inventoryComponents} hint="Product and on-prem inventory" icon="▦" />
            <MetricCard label="Impacted components" value={summary.impacted} hint="Confirmed impact requiring action" icon="◎" tone="warning" />
          </div>
          <div className="dashboard-grid">
            <section className="content-card findings-card">
              <div className="card-heading"><div><h2>Recent impact findings</h2><p>Latest changes across your assigned teams</p></div><button type="button" className="text-button" onClick={() => window.location.assign("/")}>View all <span>→</span></button></div>
              {findings.length ? <div className="table-scroll"><table><thead><tr><th>CVE</th><th>Component</th><th>Product</th><th>Verdict</th><th>Status</th><th>Updated</th></tr></thead><tbody>
                {findings.map(row => <tr key={row.id}><td className="cve-cell">{row.cve || row.advisoryId || "—"}</td><td>{row.component || "—"}</td><td>{row.product || "—"}</td><td><StatusPill value={row.verdict} /></td><td><StatusPill value={row.status || "Open"} /></td><td className="date-cell">{formatDate(row.updatedAt)}</td></tr>)}
              </tbody></table></div> : <div className="empty-state"><span>◎</span><strong>No impact findings to display</strong><p>Findings will appear here after inventory impact analysis completes.</p></div>}
            </section>
            <section className="content-card posture-card">
              <div className="card-heading"><div><h2>Remediation overview</h2><p>Current lifecycle status</p></div></div>
              <div className="posture-total"><strong>{summary.impacted + summary.needsReview + summary.verifiedPatched}</strong><span>Tracked findings</span></div>
              <div className="progress-list">
                <ProgressRow label="Impacted" value={summary.impacted} total={summary.impacted + summary.needsReview + summary.verifiedPatched} tone="orange" />
                <ProgressRow label="Needs review" value={summary.needsReview} total={summary.impacted + summary.needsReview + summary.verifiedPatched} tone="blue" />
                <ProgressRow label="Verified patched" value={summary.verifiedPatched} total={summary.impacted + summary.needsReview + summary.verifiedPatched} tone="green" />
              </div>
              <div className="posture-footnote">Counts reflect the latest saved impact assessment.</div>
            </section>
          </div>
        </>
      )}
    </section>
  );
}

function MetricCard({ label, value, hint, icon, tone = "" }) {
  return <article className={"metric-card " + tone}><div className="metric-top"><span>{label}</span><span className="metric-icon">{icon}</span></div><strong>{Number(value || 0).toLocaleString()}</strong><small>{hint}</small></article>;
}

function ProgressRow({ label, value, total, tone }) {
  const width = total ? Math.max(0, Math.min(100, value / total * 100)) : 0;
  return <div className="progress-row"><div><span>{label}</span><strong>{Number(value || 0).toLocaleString()}</strong></div><div className="progress-track"><i className={tone} style={{ width: width + "%" }} /></div></div>;
}

function StatusPill({ value }) {
  const safe = String(value || "Unknown").toLowerCase().replace(/[^a-z0-9]+/g, "-");
  return <span className={"status-pill " + safe}>{value || "Unknown"}</span>;
}

function DashboardSkeleton() {
  return <div className="skeleton-area"><div className="metric-grid">{[1, 2, 3, 4].map(item => <div className="skeleton-card" key={item} />)}</div><div className="skeleton-wide" /></div>;
}

function ModulePlaceholder({ pageId, user }) {
  const title = NAV_ITEMS.find(item => item.id === pageId)?.label || "Module";
  const description = {
    products: "Manage product ownership, teams and product SPOCs.",
    inventory: "Maintain component inventory and trigger asynchronous impact analysis.",
    feeds: "Monitor CISA KEV, NVD, EPSS, CERT-In and other threat intelligence sources.",
    results: "Review paginated impact results, CVSS, EPSS and exploitation signals.",
    remediation: "Track acknowledgement, patching, validation and audit history.",
    reports: "Review security posture, inventory health and vulnerability trends.",
    administration: "Manage users, teams, authentication and notification settings."
  }[pageId] || "This workspace module is being migrated.";
  return (
    <section className="module-placeholder">
      <span className="eyebrow">REACT MIGRATION</span><h1>{title}</h1><p>{description}</p>
      <div className="migration-card"><div className="migration-icon">↗</div><div><strong>This module is being moved to the new frontend.</strong><p>Your current workspace remains available while this screen is migrated and tested.</p><a href="/">Open the current {title.toLowerCase()} module ↗</a></div></div>
      <div className="migration-meta">Signed in as {user.displayName || user.username} · {user.role}</div>
    </section>
  );
}
