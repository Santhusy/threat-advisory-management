import { Fragment, useCallback, useEffect, useRef, useState } from "react";
import { ApiError, api, clearToken, saveToken } from "./api.js";
import ModulePage from "./ModulePages.jsx";

const NAV_ITEMS = [
  { id: "dashboard", label: "Dashboard", icon: "▦" },
  { id: "products", label: "Product Management", icon: "▣" },
  { id: "results", label: "Impact Results", icon: "⚑" },
  { id: "critical-advisories", label: "Critical Advisory Management", icon: "🚨" },
  { id: "news", label: "Threat Intelligence News", icon: "▤" },
  { id: "feeds", label: "Threat Feeds", icon: "↻", admin: true },
  { id: "sources", label: "Source Catalog", icon: "◎", admin: true },
  { id: "notifications", label: "Notifications & Reminders", icon: "✉", admin: true },
  { id: "priority", label: "Risk Prioritization", icon: "⚑", admin: true },
  { id: "teams", label: "Team Management", icon: "◫", admin: true },
  { id: "reports", label: "Reports", icon: "▥" },
  { id: "configurations", label: "Configurations", icon: "⚙", superAdmin: true },
  { id: "advisory-cleanup", label: "Historical Advisory Cleanup", icon: "⌫", superAdmin: true }
];

const EMPTY_SUMMARY = {
  advisories: 0,
  critical: 0,
  inventoryComponents: 0,
  impacted: 0,
  needsReview: 0,
  verifiedPatched: 0,
  totalCves: 0,
  impactedCves: 0,
  needsReviewCves: 0,
  actionRequiredCves: 0,
  verifiedPatchedCves: 0
};

const SESSION_IDLE_TIMEOUT_MS = 5 * 60 * 1000;
const SESSION_ACTIVITY_HEARTBEAT_MS = 10 * 1000;
const LAST_ACTIVITY_KEY = "tas_last_activity";

function isElevated(user) {
  return ["admin", "superadmin"].includes(String(user?.role || "").toLowerCase());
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
  return "finding:" + String(row?.id || row?.cve || row?.advisoryId || JSON.stringify(row));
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
    const remediationSummary = ordered.find(row => row.componentRemediationSummary)?.componentRemediationSummary || summarizeComponentRemediation(ordered);
    const primaryCritical = ordered.find(row => row.isPrimaryCriticalAssignment === true);
    return { ...group, rows: ordered, latest: primaryCritical || ordered[0], primaryCritical, latestUpdated, cveCount: ordered.length, remediationSummary };
  }).sort((a, b) => (Date.parse(b.latest?.publishedDate || b.latest?.reportedDate || "") || 0) - (Date.parse(a.latest?.publishedDate || a.latest?.reportedDate || "") || 0));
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
  const [bootFailure, setBootFailure] = useState(false);
  const [activePage, setActivePage] = useState("dashboard");
  const [dark, setDark] = useState(() => window.localStorage.getItem("tas_theme") === "dark");
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [notificationOpen, setNotificationOpen] = useState(false);
  const [notifications, setNotifications] = useState([]);
  const [notificationsLoading, setNotificationsLoading] = useState(false);
  const [notificationsError, setNotificationsError] = useState("");
  const [notificationsNotice, setNotificationsNotice] = useState("");
  const [clearingNotifications, setClearingNotifications] = useState(false);

  useEffect(() => {
    document.documentElement.dataset.theme = dark ? "dark" : "light";
    window.localStorage.setItem("tas_theme", dark ? "dark" : "light");
  }, [dark]);

  useEffect(() => {
    if (!user?.id) { setNotifications([]); return undefined; }
    let active = true;
    api("/api/notifications").then(result => {
      if (active) setNotifications(Array.isArray(result?.notifications) ? result.notifications : []);
    }).catch(() => { if (active) setNotifications([]); });
    return () => { active = false; };
  }, [user?.id]);

  async function toggleNotifications() {
    const opening = !notificationOpen;
    setNotificationOpen(opening);
    if (!opening) return;
    setNotificationsLoading(true);
    setNotificationsError("");
    try {
      const result = await api("/api/notifications");
      setNotifications(Array.isArray(result?.notifications) ? result.notifications : []);
    } catch (error) {
      setNotificationsError(error.message || "Unable to load assigned notifications.");
    } finally {
      setNotificationsLoading(false);
    }
  }

  async function clearAllNotifications() {
    if (!notifications.length || clearingNotifications) return;
    if (!window.confirm("Clear all notifications assigned to your account? This will not change or delete any impact findings.")) return;
    setClearingNotifications(true);
    setNotificationsError("");
    setNotificationsNotice("");
    try {
      const result = await api("/api/notifications/clear", { method: "POST", body: {} });
      setNotifications([]);
      setNotificationsNotice((Number(result?.cleared) || 0) + " notification(s) cleared.");
    } catch (error) {
      setNotificationsError(error.message || "Unable to clear notifications.");
    } finally {
      setClearingNotifications(false);
    }
  }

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
          // The server is the source of truth for session expiry. A browser-side
          // timestamp can be stale after sleep, refresh, or cross-tab activity.
          try {
            const identity = await api("/api/me");
            if (!cancelled) {
              const now = Date.now();
              window.localStorage.setItem(LAST_ACTIVITY_KEY, String(now));
              setUser(identity.user);
              setBootError("");
              // Refresh the server-side idle window after identity validation.
              void api("/api/session/activity", { method: "POST", body: {} }).catch(() => {});
            }
          } catch (error) {
            if (error instanceof ApiError && error.status === 401) {
              clearToken();
              window.localStorage.removeItem(LAST_ACTIVITY_KEY);
            } else if (!cancelled) {
              // Do not turn a temporary server/database failure into a sign-out.
              setBootError(error.message || "Unable to validate the saved session.");
              setBootFailure(true);
            }
          }
        }
      } catch (error) {
        if (!cancelled) {
          setBootError(error.message || "Application startup failed.");
          setBootFailure(true);
        }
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
    window.localStorage.setItem(LAST_ACTIVITY_KEY, String(Date.now()));
    // Load the authoritative profile, including the global module switches,
    // before rendering role- and module-scoped navigation after login.
    const identity = await api("/api/me");
    if (!identity?.user?.id) throw new Error("The server did not return a valid user profile.");
    setUser(identity.user);
    setBootError("");
  }, [setupRequired]);

  const handleLogout = useCallback((reason = "") => {
    const hadSession = !!window.localStorage.getItem("tas_token");
    // Click handlers receive a React event; only explicit string reasons belong in UI state.
    const logoutMessage = typeof reason === "string" ? reason : "";

    // Clear local state first so React immediately renders the login screen.
    clearToken();
    window.localStorage.removeItem(LAST_ACTIVITY_KEY);
    setUser(null);
    setActivePage("dashboard");
    setMobileNavOpen(false);
    setNotificationOpen(false);
    setNotifications([]);
    setBootError(logoutMessage);

    // Server-side invalidation is best-effort and must not block the UI transition.
    if (hadSession) {
      void api("/api/logout", { method: "POST", body: {} }).catch(() => {});
    }
  }, []);

  useEffect(() => {
    if (!user?.id) return undefined;

    let lastActivityAt = Number(window.localStorage.getItem(LAST_ACTIVITY_KEY)) || Date.now();
    let lastStorageWriteAt = 0;
    let lastHeartbeatAt = 0;
    let idleTimer = null;
    let logoutStarted = false;

    const latestActivity = () => {
      const sharedActivityAt = Number(window.localStorage.getItem(LAST_ACTIVITY_KEY));
      if (Number.isFinite(sharedActivityAt) && sharedActivityAt > lastActivityAt) {
        lastActivityAt = sharedActivityAt;
      }
      return lastActivityAt;
    };

    const logoutForInactivity = () => {
      if (logoutStarted) return;
      logoutStarted = true;
      void handleLogout("You were signed out automatically after 5 minutes of inactivity.");
    };

    const scheduleIdleCheck = () => {
      if (idleTimer !== null) window.clearTimeout(idleTimer);
      const remaining = SESSION_IDLE_TIMEOUT_MS - (Date.now() - latestActivity());
      if (remaining <= 0) {
        logoutForInactivity();
        return;
      }
      idleTimer = window.setTimeout(scheduleIdleCheck, remaining);
    };

    const sendActivityHeartbeat = now => {
      if (now - lastHeartbeatAt < SESSION_ACTIVITY_HEARTBEAT_MS) return;
      lastHeartbeatAt = now;
      api("/api/session/activity", { method: "POST", body: {} }).catch(error => {
        if (error instanceof ApiError && error.status === 401) logoutForInactivity();
      });
    };

    const recordUserActivity = () => {
      if (logoutStarted) return;
      const now = Date.now();
      const previousActivityAt = latestActivity();
      if (now - previousActivityAt >= SESSION_IDLE_TIMEOUT_MS) {
        logoutForInactivity();
        return;
      }

      lastActivityAt = now;
      if (now - lastStorageWriteAt >= 1000) {
        window.localStorage.setItem(LAST_ACTIVITY_KEY, String(now));
        lastStorageWriteAt = now;
      }
      scheduleIdleCheck();
      sendActivityHeartbeat(now);
    };

    const handleStorageActivity = event => {
      if (event.key !== LAST_ACTIVITY_KEY || !event.newValue) return;
      const sharedActivityAt = Number(event.newValue);
      if (!Number.isFinite(sharedActivityAt) || sharedActivityAt <= lastActivityAt) return;
      lastActivityAt = sharedActivityAt;
      scheduleIdleCheck();
    };

    const checkOnReturn = () => {
      if (document.visibilityState === "visible") scheduleIdleCheck();
    };

    const activityEvents = ["pointerdown", "pointermove", "keydown", "touchstart", "wheel", "scroll"];
    for (const eventName of activityEvents) {
      window.addEventListener(eventName, recordUserActivity, { passive: true });
    }
    window.addEventListener("storage", handleStorageActivity);
    window.addEventListener("focus", recordUserActivity);
    document.addEventListener("visibilitychange", checkOnReturn);
    scheduleIdleCheck();

    return () => {
      if (idleTimer !== null) window.clearTimeout(idleTimer);
      for (const eventName of activityEvents) {
        window.removeEventListener(eventName, recordUserActivity, { passive: true });
      }
      window.removeEventListener("storage", handleStorageActivity);
      window.removeEventListener("focus", recordUserActivity);
      document.removeEventListener("visibilitychange", checkOnReturn);
    };
  }, [user?.id, handleLogout]);

  if (booting) return <FullPageState title="Loading Threavise" detail="Checking your secure session…" />;
  if (bootFailure) return <SessionRecoveryState detail={bootError} />;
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

  const activeLabel = NAV_ITEMS.find(item => item.id === activePage)?.label || "Dashboard";
  const roleLabel = String(user.role || "").toLowerCase() === "superadmin" ? "Super Admin"
    : String(user.role || "").toLowerCase() === "admin" ? "Administrator"
    : String(user.role || "").toLowerCase() === "analyst" ? "Analyst" : "Viewer";

  return (
    <div className={"app-shell legacy-workspace" + (sidebarCollapsed ? " sidebar-collapsed" : "") + (mobileNavOpen ? " mobile-nav-open" : "")}>
      <Sidebar user={user} activePage={activePage} collapsed={sidebarCollapsed} mobileOpen={mobileNavOpen}
        onToggleCollapse={() => setSidebarCollapsed(value => !value)}
        onNavigate={page => { setActivePage(page); setMobileNavOpen(false); setNotificationOpen(false); }} />
      <main className="main-area legacy-main-area">
        <header className="topbar legacy-topbar">
          <button className="legacy-mobile-menu" type="button" aria-label="Open navigation" onClick={() => setMobileNavOpen(value => !value)}>☰</button>
          {sidebarCollapsed && <button className="legacy-sidebar-expand" type="button" title="Show sidebar" aria-label="Show sidebar" onClick={() => setSidebarCollapsed(false)}>☰</button>}
          <b className="legacy-top-title">{activeLabel}</b>
          <div className="topbar-actions legacy-topbar-actions">
            <button className="legacy-theme-toggle" type="button" onClick={() => setDark(value => !value)} aria-label={dark ? "Switch to light mode" : "Switch to dark mode"} aria-pressed={dark}>
              <span aria-hidden="true">◐</span> {dark ? "Light" : "Dark"}
            </button>
            <span className="legacy-user-role" title={user.displayName || user.username}>{roleLabel}</span>
            <button className="legacy-notification-button" type="button" onClick={toggleNotifications}>Notifications <span>{notifications.length}</span></button>
            <button className="legacy-signout-button" type="button" onClick={() => handleLogout()}>Sign out</button>
          </div>
        </header>
        <div className="page-container legacy-page-container">
          {activePage === "dashboard"
            ? <DashboardPage user={user} onNavigate={page => setActivePage(page)} />
            : <ModulePage pageId={activePage} user={user} />}
        </div>
      </main>
      {mobileNavOpen && <button className="legacy-mobile-backdrop" type="button" aria-label="Close navigation" onClick={() => setMobileNavOpen(false)} />}
      {notificationOpen && <>
        <button className="legacy-notification-backdrop" type="button" aria-label="Close notifications" onClick={() => setNotificationOpen(false)} />
        <section className="legacy-notification-panel" role="dialog" aria-modal="true" aria-label="Assigned advisory notifications">
          <div className="legacy-notification-heading"><div><strong>Assigned advisory notifications</strong><p>Active findings assigned to your account.</p></div>
            <div className="legacy-notification-heading-actions">
              <button type="button" className="legacy-notification-clear" onClick={clearAllNotifications} disabled={!notifications.length || notificationsLoading || clearingNotifications}>{clearingNotifications ? "Clearing…" : "Clear all"}</button>
              <button type="button" onClick={() => setNotificationOpen(false)} aria-label="Close">×</button>
            </div>
          </div>
          {notificationsNotice && <div className="legacy-notification-notice" role="status">{notificationsNotice}</div>}
          {notificationsLoading ? <div className="module-loading">Loading notifications…</div>
            : notificationsError ? <div className="error-message" role="alert">{notificationsError}</div>
            : notifications.length ? <div className="legacy-notification-list">
              {notifications.map(item => <article className="legacy-notification-card" key={item.id}>
                <div className="legacy-notification-card-heading"><strong>{item.cve || "Advisory"}</strong><StatusPill value={item.verdict} /></div>
                <div className="legacy-notification-grid">
                  <div><span>Component</span><b>{item.component || "—"}</b></div><div><span>Product</span><b>{item.product || "—"}</b></div>
                  <div><span>Action status</span><b>{item.status || "Open"}</b></div><div><span>Severity</span><b>{item.severity || "—"}</b></div>
                </div>
                <button type="button" className="text-button" onClick={() => { setNotificationOpen(false); setActivePage("results"); }}>Open Impact Results →</button>
              </article>)}
            </div> : <div className="empty-state"><strong>No active advisories are currently assigned to you.</strong></div>}
        </section>
      </>}
    </div>
  );
}

function FullPageState({ title, detail }) {
  return <div className="full-page-state"><img className="brand-mark brand-logo-image" src="/threavise-logo.webp" alt="" /><h1>{title}</h1><p>{detail}</p><span className="loader" /></div>;
}

function SessionRecoveryState({ detail }) {
  return <div className="full-page-state" role="alert">
    <img className="brand-mark brand-logo-image" src="/threavise-logo.webp" alt="" />
    <h1>Unable to verify your session</h1>
    <p>{detail || "The server is temporarily unavailable. Your saved session has been retained."}</p>
    <button className="primary-button" type="button" onClick={() => window.location.reload()}>Retry connection</button>
  </div>;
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
        <div className="login-brand"><img className="brand-mark brand-logo-image" src="/threavise-logo.webp" alt="" /><div><strong>Threavise</strong><small>SECURITY INTELLIGENCE</small></div></div>
        <div className="login-heading"><span className="eyebrow">{setupRequired ? "INITIAL CONFIGURATION" : "SECURE WORKSPACE"}</span><h1>{setupRequired ? "Create your administrator" : "Welcome back"}</h1><p>{setupRequired ? "Set up the first Super Admin account to secure your workspace." : "Sign in to continue to your security workspace."}</p></div>
        <form onSubmit={submit} className="login-form">
          {setupRequired && <label>One-time setup token<input type="password" value={setupToken} onChange={event => setSetupToken(event.target.value)} required autoComplete="off" /></label>}
          <label>Username<input value={username} onChange={event => setUsername(event.target.value)} required autoComplete="username" /></label>
          <label>Password<input type="password" value={password} onChange={event => setPassword(event.target.value)} required autoComplete={setupRequired ? "new-password" : "current-password"} /></label>
          {error && <div className="error-message" role="alert">{error}</div>}
          <button className="primary-button full-width" type="submit" disabled={busy}>{busy ? "Signing in…" : setupRequired ? "Create Super Admin" : "Sign in"}</button>
        </form>
        {!setupRequired && <button className="forgot-password" type="button" onClick={forgotPassword}>Forgot password?</button>}
        {googleSsoEnabled && !setupRequired && <><div className="separator"><span>or</span></div><a className="secondary-button full-width" href="/auth/google?returnTo=/">Continue with Google Workspace</a></>}
        <div className="login-footer">Threavise · Security Intelligence</div>
      </section>
      <div className="login-ambient ambient-one" /><div className="login-ambient ambient-two" />
    </div>
  );
}

function Sidebar({ user, activePage, collapsed, mobileOpen, onNavigate, onToggleCollapse }) {
  const visibleItems = NAV_ITEMS.filter(item =>
    (!item.admin || isElevated(user)) &&
    (!item.superAdmin || String(user?.role || "").toLowerCase() === "superadmin") &&
    (item.id !== "critical-advisories" || (user?.criticalAdvisoryModuleEnabled === true && (isElevated(user) || user?.criticalAdvisoryTeamAccess === true)))
  );
  return (
    <aside className={"sidebar legacy-sidebar" + (collapsed ? " is-collapsed" : "") + (mobileOpen ? " is-mobile-open" : "")} id="appSidebar">
      <div className="sidebar-brand legacy-sidebar-brand">
        <img className="brand-mark brand-logo-image" src="/threavise-logo.webp" alt="" />
        <div className="legacy-brand-copy"><strong>Threavise</strong><small>SECURITY INTELLIGENCE</small></div>
        <button className="legacy-sidebar-collapse" type="button" onClick={onToggleCollapse} title={collapsed ? "Show sidebar" : "Hide sidebar"} aria-label={collapsed ? "Show sidebar" : "Hide sidebar"} aria-expanded={!collapsed}>{collapsed ? "›" : "‹"}</button>
      </div>
      <nav className="primary-nav legacy-primary-nav" aria-label="Primary navigation">
        {visibleItems.map(item => <button key={item.id} type="button" title={collapsed ? item.label : undefined}
          className={activePage === item.id ? "nav-item active" : "nav-item"} onClick={() => onNavigate(item.id)}>
          <span className="nav-icon">{item.icon}</span><span className="legacy-nav-label">{item.label}</span>
        </button>)}
      </nav>
    </aside>
  );
}

function DashboardPage({ user, onNavigate }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [scanBusy, setScanBusy] = useState(false);
  const [lastUpdated, setLastUpdated] = useState(null);
  const [teamFilter, setTeamFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [verdictFilter, setVerdictFilter] = useState("");
  const [latestTeamFilter, setLatestTeamFilter] = useState("");
  const [latestProductFilter, setLatestProductFilter] = useState("");
  const [latestStatusFilter, setLatestStatusFilter] = useState("");
  const [latestVerdictFilter, setLatestVerdictFilter] = useState("");
  const [latestDateFrom, setLatestDateFrom] = useState("");
  const [latestDateTo, setLatestDateTo] = useState("");
  const [latestSort, setLatestSort] = useState("updated-desc");
  const [watchPageSize, setWatchPageSize] = useState(10);
  const [watchPage, setWatchPage] = useState(0);
  const [watchSort, setWatchSort] = useState("epss-desc");
  const [watchDateFrom, setWatchDateFrom] = useState("");
  const [watchDateTo, setWatchDateTo] = useState("");
  const [expandedFindingId, setExpandedFindingId] = useState("");
  const [historyByFinding, setHistoryByFinding] = useState({});
  const [historyLoadingId, setHistoryLoadingId] = useState("");
  const [historyErrorByFinding, setHistoryErrorByFinding] = useState({});
  const busy = useRef(false);

  const load = useCallback(async (signal) => {
    if (busy.current || document.visibilityState === "hidden") return;
    busy.current = true; setError("");
    try {
      setData(await api("/api/dashboard-summary", { signal }));
      setLastUpdated(new Date());
    } catch (requestError) {
      if (requestError?.name !== "AbortError") setError(requestError.message || "Dashboard could not be loaded.");
    } finally { busy.current = false; setLoading(false); }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    load(controller.signal);
    const interval = window.setInterval(() => { if (document.visibilityState === "visible") load(); }, 60000);
    const onVisibility = () => { if (document.visibilityState === "visible") load(); };
    document.addEventListener("visibilitychange", onVisibility);
    return () => { controller.abort(); window.clearInterval(interval); document.removeEventListener("visibilitychange", onVisibility); };
  }, [load]);

  async function refreshImpactScan() {
    setScanBusy(true); setError(""); setNotice("");
    try {
      await api("/api/scan", { method: "POST", body: {} });
      await load(); setNotice("Impact scan requested. Dashboard figures have been refreshed.");
    } catch (requestError) { setError(requestError.message || "Impact scan could not be started."); }
    finally { setScanBusy(false); }
  }

  async function toggleFindingHistory(row) {
    const group = latestComponentGroups.find(item => item.latest?.id === row?.id);
    const findingId = row?.id;
    if (!findingId || !group) return;
    if (expandedFindingId === findingId) {
      setExpandedFindingId("");
      return;
    }
    setExpandedFindingId(findingId);
    setHistoryErrorByFinding(current => ({ ...current, [findingId]: "" }));
    if (Object.prototype.hasOwnProperty.call(historyByFinding, findingId)) return;
    setHistoryLoadingId(findingId);
    try {
      const findingsInGroup = Array.isArray(group.rows) ? group.rows : [row];
      const responses = await Promise.all(findingsInGroup.map(async finding => {
        const response = await api("/api/remediation/history?resultId=" + encodeURIComponent(finding.id));
        return (Array.isArray(response?.items) ? response.items : []).map(item => ({
          ...item,
          cve: item.cve || finding.cve || finding.advisoryId || "Advisory",
          findingId: finding.id
        }));
      }));
      const combined = responses.flat().sort((a, b) =>
        (Date.parse(b.changedAt || b.createdAt || "") || 0) -
        (Date.parse(a.changedAt || a.createdAt || "") || 0)
      );
      setHistoryByFinding(current => ({ ...current, [findingId]: combined }));
    } catch (requestError) {
      setHistoryErrorByFinding(current => ({
        ...current,
        [findingId]: requestError.message || "Unable to load this component's audit history."
      }));
    } finally {
      setHistoryLoadingId(current => current === findingId ? "" : current);
    }
  }

  const summary = data?.summary || EMPTY_SUMMARY;
  const teams = Array.isArray(data?.teams) ? data.teams : [];
  const findings = Array.isArray(data?.recentResults) ? data.recentResults : [];
  const grouped = Array.isArray(data?.teamStatusSummary) ? data.teamStatusSummary : [];
  const cveStatusSummary = Array.isArray(data?.cveStatusSummary) ? data.cveStatusSummary : [];
  const watchRows = Array.isArray(data?.watchlist) ? data.watchlist : [];
  const watchCounts = data?.watchlistCounts || {};
  const statusOptions = [...new Set(["Open", "Acknowledged", "In Progress", "Patch Applied", "Verified Patched", "Not Affected", "Accepted risk", "False positive", "N/A", ...grouped.map(row => row.status).filter(Boolean)])];
  const verdictOptions = [...new Set(["IMPACTED", "LIKELY IMPACTED", "VERIFY MATCH", "NOT AFFECTED", "NOT IMPACTED", ...grouped.map(row => row.verdict).filter(Boolean)])];
  const rows = grouped.filter(row => (!teamFilter || String(row.teamId || "") === teamFilter) && (!statusFilter || row.status === statusFilter) && (!verdictFilter || row.verdict === verdictFilter));
  const byTeam = new Map();
  rows.forEach(row => {
    const key = String(row.teamId || "unassigned");
    const item = byTeam.get(key) || { teamId: row.teamId || "", teamName: row.teamName || "Unassigned", flagged: 0, open: 0, patched: 0, total: 0, impacted: 0, totalCves: 0, impactedCves: 0, actionRequiredCves: 0, verifiedPatchedCves: 0 };
    item.total += row.count;
    item.totalCves += Number(row.cveCount || 0);
    item.impactedCves += Number(row.actionableCveCount || 0);
    item.actionRequiredCves += Number(row.actionRequiredCount || 0);
    item.verifiedPatchedCves += Number(row.verifiedPatchedCveCount || 0);
    if (["IMPACTED", "LIKELY IMPACTED", "VERIFY MATCH"].includes(String(row.verdict || "").toUpperCase())) {
      item.flagged += row.count;
      if (!["Verified Patched", "Not Affected", "False positive", "Accepted risk", "N/A"].includes(row.status)) item.open += row.count;
      if (["Open", "Acknowledged", "In Progress", "Patch Applied", "Validation Pending", "Action Required"].includes(row.status || "Open")) item.impacted += row.count;
    }
    if (row.status === "Verified Patched") item.patched += row.count;
    byTeam.set(key, item);
  });
  const teamSummary = [...byTeam.values()].sort((a, b) => b.flagged - a.flagged);
  // Union inventory component IDs across verdict groups: each current inventory component
  // contributes once per remediation status, matching the dashboard KPI counting rule.
  const statusSummary = statusOptions.map(status => {
    const componentKeys = new Set();
    rows.filter(row => row.status === status).forEach(row =>
      (row.componentKeys || []).forEach(key => componentKeys.add(key))
    );
    return { status, count: componentKeys.size };
  }).filter(row => row.count > 0).sort((a, b) => b.count - a.count);
  const statusTotal = statusSummary.reduce((sum, row) => sum + row.count, 0);
  const cveStatusTotal = cveStatusSummary.reduce((sum, row) => sum + Number(row.count || 0), 0);
  const impactByTeam = teamSummary.filter(row => row.impacted || row.patched).sort((a, b) => b.impacted + b.patched - a.impacted - a.patched);
  const impactedTotal = impactByTeam.reduce((sum, row) => sum + row.impacted, 0);
  const verifiedTotal = impactByTeam.reduce((sum, row) => sum + row.patched, 0);
  const maxStatus = Math.max(1, ...statusSummary.map(row => row.count));
  const maxTeamValue = Math.max(1, ...impactByTeam.flatMap(row => [row.impacted, row.patched]));
  const filteredWatchRows = watchRows.filter(row => {
    const reported = String(row.publishedDate || "").slice(0, 10);
    return (!watchDateFrom || (reported && reported >= watchDateFrom)) && (!watchDateTo || (reported && reported <= watchDateTo));
  });
  const pageCount = Math.max(1, Math.ceil(filteredWatchRows.length / watchPageSize));
  const safePage = Math.min(watchPage, pageCount - 1);
  const sortedWatchRows = [...filteredWatchRows].sort((a, b) => {
    if (watchSort.startsWith("published_date")) {
      const comparison = String(a.publishedDate || "").localeCompare(String(b.publishedDate || ""));
      return watchSort.endsWith("asc") ? comparison : -comparison;
    }
    const metric = watchSort.startsWith("cvss") ? "cvss" : "epss";
    const av = Number(a[metric]), bv = Number(b[metric]);
    const aValid = a[metric] !== undefined && a[metric] !== null && a[metric] !== "" && Number.isFinite(av);
    const bValid = b[metric] !== undefined && b[metric] !== null && b[metric] !== "" && Number.isFinite(bv);
    if (aValid !== bValid) return aValid ? -1 : 1;
    if (aValid && av !== bv) return watchSort.endsWith("asc") ? av - bv : bv - av;
    return (a.priority === "Critical" ? 0 : 1) - (b.priority === "Critical" ? 0 : 1);
  });
  const visibleWatchRows = sortedWatchRows.slice(safePage * watchPageSize, (safePage + 1) * watchPageSize);
  const dashboardLifecycleStatuses = new Set(["open", "acknowledged", "in progress", "patch applied", "validation pending", "verified patched", "not affected", "accepted risk", "false positive"]);
  const latestFindingBase = findings.filter(row =>
    ["IMPACTED", "LIKELY IMPACTED", "VERIFY MATCH"].includes(String(row.verdict || "").toUpperCase()) ||
    dashboardLifecycleStatuses.has(String(row.status || "").trim().toLowerCase())
  );
  const latestProducts = [...new Set(latestFindingBase.map(row => String(row.product || "").trim()).filter(Boolean))].sort((a, b) => a.localeCompare(b));
  const latestStatuses = [...new Set(["Action Required", ...latestFindingBase.map(row => String(row.status || "Open").trim()).filter(Boolean)])].sort((a, b) => a.localeCompare(b));
  const latestVerdicts = [...new Set(latestFindingBase.map(row => String(row.verdict || "").trim()).filter(Boolean))].sort((a, b) => a.localeCompare(b));
  const latestFindings = latestFindingBase.filter(row => {
    const reported = String(row.publishedDate || row.reportedDate || "").slice(0, 10);
    return (!latestTeamFilter || String(row.teamId || "") === latestTeamFilter) &&
      (!latestProductFilter || String(row.product || "") === latestProductFilter) &&
      (!latestVerdictFilter || String(row.verdict || "") === latestVerdictFilter) &&
      (!latestDateFrom || (reported && reported >= latestDateFrom)) &&
      (!latestDateTo || (reported && reported <= latestDateTo));
  }).sort((a, b) => {
    const [field, direction] = latestSort.split("-");
    let comparison = 0;
    if (field === "updated") comparison = (Date.parse(a.updatedAt || "") || 0) - (Date.parse(b.updatedAt || "") || 0);
    else if (field === "reported") comparison = (Date.parse(a.publishedDate || a.reportedDate || "") || 0) - (Date.parse(b.publishedDate || b.reportedDate || "") || 0);
    else if (field === "product") comparison = String(a.product || "").localeCompare(String(b.product || ""));
    else if (field === "team") comparison = String(a.teamName || teamName(a.teamId)).localeCompare(String(b.teamName || teamName(b.teamId)));
    else if (field === "status") comparison = String(a.status || "Open").localeCompare(String(b.status || "Open"));
    else if (field === "cve") comparison = String(a.cve || a.advisoryId || "").localeCompare(String(b.cve || b.advisoryId || ""));
    else if (field === "severity") {
      const rank = value => ({ critical: 4, high: 3, medium: 2, low: 1 }[String(value || "").toLowerCase()] || 0);
      comparison = rank(a.severity) - rank(b.severity);
    }
    return direction === "asc" ? comparison : -comparison;
  });
  const latestComponentGroups = groupFindingsByComponent(latestFindings).filter(group =>
    !latestStatusFilter || group.remediationSummary.status === latestStatusFilter ||
    group.rows.some(row => String(row.status || "Open") === latestStatusFilter)
  );
  const visibleLatestFindingCount = latestComponentGroups.reduce((total, group) => total + (group.remediationSummary.cveCount || group.cveCount), 0);
  const metric = value => Number(value || 0).toLocaleString();
  const teamName = id => teams.find(team => String(team.id) === String(id || ""))?.name || "Unassigned";
  const watchFrom = filteredWatchRows.length ? safePage * watchPageSize + 1 : 0;
  const watchTo = Math.min(filteredWatchRows.length, (safePage + 1) * watchPageSize);

  return (
    <section className="dashboard-page legacy-dashboard">
      <div className="legacy-page-heading">
        <div><h1>Security overview</h1><p>Live impact posture, remediation progress and team ownership.</p></div>
        <div className="legacy-heading-actions"><span className="legacy-updated-label">{lastUpdated ? "Updated " + lastUpdated.toLocaleTimeString() : "Awaiting data"}</span>
          <button className="legacy-button" type="button" onClick={refreshImpactScan} disabled={scanBusy}>{scanBusy ? "Refreshing…" : "Refresh impact scan"}</button></div>
      </div>
      {error && <div className="error-banner" role="alert">{error}<button type="button" onClick={() => load()}>Retry</button></div>}
      {notice && <div className="success-notice">{notice}<button type="button" onClick={() => setNotice("")}>Dismiss</button></div>}
      {loading && !data ? <div className="legacy-kpi-grid">{[1, 2, 3, 4, 5, 6, 7].map(item => <div className="legacy-kpi-card skeleton-card" key={item} />)}</div> : <>
        <div className="legacy-kpi-grid">
          <article className="legacy-kpi-card"><label>Advisories</label><strong>{metric(summary.advisories)}</strong></article>
          <article className="legacy-kpi-card"><label>Impacted components</label><strong className="risk-red">{metric(summary.impacted)}</strong></article>
          <article className="legacy-kpi-card"><label>Likely / verify components</label><strong className="risk-orange">{metric(summary.needsReview)}</strong></article>
          <article className="legacy-kpi-card"><label>Verified patched components</label><strong className="risk-green">{metric(summary.verifiedPatched)}</strong></article>
          <article className="legacy-kpi-card"><label>Total matched CVEs</label><strong>{metric(summary.totalCves)}</strong></article>
          <article className="legacy-kpi-card"><label>Impacted CVEs</label><strong className="risk-red">{metric(summary.impactedCves)}</strong></article>
          <article className="legacy-kpi-card"><label>Action required CVEs</label><strong className="risk-orange">{metric(summary.actionRequiredCves)}</strong></article>
          <article className="legacy-kpi-card"><label>Verified patched CVEs</label><strong className="risk-green">{metric(summary.verifiedPatchedCves)}</strong></article>
          <article className="legacy-kpi-card"><label>Awaiting verification</label><strong className="risk-orange">{metric(summary.awaitingVerification)}</strong></article>
          <article className="legacy-kpi-card"><label>N/A components</label><strong>{metric(summary.naComponents)}</strong></article>
          <article className="legacy-kpi-card"><label>Inventory items</label><strong>{metric(summary.inventoryComponents)}</strong></article>
        </div>

        <section className="legacy-panel legacy-watchlist-panel">
          <div className="legacy-panel-heading"><div><h2>High-risk CVE / EPSS watchlist</h2><p>Automatically highlights CISA KEV-listed findings and Critical / High risk findings based on the configured CVSS and EPSS policy.</p></div>
            <label className="legacy-page-size">Display <select value={watchPageSize} onChange={event => { setWatchPageSize(Number(event.target.value)); setWatchPage(0); }}><option value={5}>5</option><option value={10}>10</option><option value={20}>20</option><option value={50}>50</option></select> per page</label>
          </div>
          <div className="legacy-watchlist-summary">
            <div><span>Total watchlist CVEs</span><strong>{metric(watchCounts.total || watchRows.length)}</strong></div>
            <div><span>Critical + High</span><strong>{metric(watchCounts.criticalHigh || watchRows.length)}</strong></div>
            <div className="is-critical"><span>Critical</span><strong>{metric(watchCounts.critical)}</strong></div>
            <div className="is-high"><span>High</span><strong>{metric(watchCounts.high)}</strong></div>
            <div><span>CISA KEV</span><strong>{metric(watchCounts.kev)}</strong></div>
            <div><span>High EPSS</span><strong>{metric(watchCounts.highEpss)}</strong></div>
          </div>
          <p className="legacy-watchlist-note">Only Critical / High CVSS, CISA KEV (known exploited), or High EPSS entries are listed. High EPSS means the score meets the configured Risk Prioritization threshold; EPSS is a probability signal, not proof of exploitation.</p>
          <div className="legacy-watchlist-tools"><label>Reported from <input type="date" value={watchDateFrom} max={watchDateTo || undefined} onChange={event => { setWatchDateFrom(event.target.value); setWatchPage(0); }} /></label><label>Reported to <input type="date" value={watchDateTo} min={watchDateFrom || undefined} onChange={event => { setWatchDateTo(event.target.value); setWatchPage(0); }} /></label><label>Sort by <select value={watchSort} onChange={event => { setWatchSort(event.target.value); setWatchPage(0); }}><option value="published_date-desc">Reported date: Newest first</option><option value="published_date-asc">Reported date: Oldest first</option><option value="epss-desc">EPSS: High to low</option><option value="epss-asc">EPSS: Low to high</option><option value="cvss-desc">CVSS: High to low</option><option value="cvss-asc">CVSS: Low to high</option></select></label></div>
          {visibleWatchRows.length ? <div className="table-scroll"><table className="legacy-table"><thead><tr><th>CVE</th><th>Reported date</th><th>Component</th><th>Product / inventory</th><th>CVSS</th><th>EPSS</th><th>Exploitation signal</th><th>Priority</th><th>Inventory status</th></tr></thead><tbody>
            {visibleWatchRows.map((row, index) => {
              const kev = row.kev === true || ["yes", "true", "1"].includes(String(row.kev || "").toLowerCase());
              const epss = row.epss !== undefined && row.epss !== null && row.epss !== "";
              return <tr key={(row.cve || row.advisoryId || index) + "|" + (row.component || "") + "|" + (row.product || "")}>
                <td><button className="legacy-link-button" type="button" onClick={() => onNavigate("results")}>{row.cve || row.advisoryId || "—"}</button></td>
                <td>{row.publishedDate ? formatDate(row.publishedDate).split(",")[0] : "—"}</td><td>{(row.componentMatches || []).length > 1 ? <><strong>{row.component || row.componentMatches[0]}</strong><details className="watchlist-match-details"><summary>{row.componentMatches.length} affected-version descriptions</summary><ul>{row.componentMatches.map((match, matchIndex) => <li key={matchIndex}>{match}</li>)}</ul></details></> : row.component || "—"}</td><td>{(row.productMatches || []).length > 1 ? <><strong>{row.productMatches[0]}</strong><small className="watchlist-match-summary">Also linked to: {row.productMatches.slice(1).join(", ")}</small></> : row.product && row.product !== "—" ? row.product : "No inventory match"}</td>
                <td>{row.cvss !== undefined && row.cvss !== null && row.cvss !== "" ? Number(row.cvss).toFixed(1) : "—"}</td>
                <td>{epss ? (Number(row.epss) * 100).toFixed(2) + "%" : "—"}</td>
                <td>{kev ? "Exploited (CISA KEV)" : epss ? "EPSS score available" : "EPSS unavailable"}</td>
                <td><span className={"legacy-risk-pill " + (row.priority === "Critical" ? "critical" : "high")}>{row.priority}</span></td>
                <td>{row.verdict === "NO PRODUCT USES THIS COMPONENT" ? "No inventory match" : row.verdict || "Not assessed"}</td>
              </tr>;
            })}
          </tbody></table></div> : <div className="legacy-empty">No Critical / High CVEs or CISA KEV entries currently meet the configured watchlist rules.</div>}
          {watchRows.length > 0 && <div className="legacy-pagination"><span>Showing {watchFrom}–{watchTo} of {filteredWatchRows.length.toLocaleString()} entries · Page {safePage + 1} of {pageCount}</span>
            <div><button className="legacy-button" type="button" disabled={safePage <= 0} onClick={() => setWatchPage(value => Math.max(0, value - 1))}>Previous</button>
              <button className="legacy-button" type="button" disabled={safePage >= pageCount - 1} onClick={() => setWatchPage(value => Math.min(pageCount - 1, value + 1))}>Next</button></div></div>}
        </section>

        <section className="legacy-panel">
          <div className="legacy-panel-heading"><div><h2>Team and action status overview</h2><p>Filter findings by owner team and remediation status.</p></div></div>
          <div className="legacy-filter-toolbar">
            <label>Team <select value={teamFilter} onChange={event => setTeamFilter(event.target.value)}><option value="">All teams</option>{teams.map(team => <option key={team.id} value={team.id}>{team.name}</option>)}</select></label>
            <label>Action status <select value={statusFilter} onChange={event => setStatusFilter(event.target.value)}><option value="">All statuses</option>{statusOptions.map(status => <option key={status}>{status}</option>)}</select></label>
            <label>Verdict <select value={verdictFilter} onChange={event => setVerdictFilter(event.target.value)}><option value="">All verdicts</option>{verdictOptions.map(verdict => <option key={verdict}>{verdict}</option>)}</select></label>
            {(teamFilter || statusFilter || verdictFilter) && <button className="legacy-link-button" type="button" onClick={() => { setTeamFilter(""); setStatusFilter(""); setVerdictFilter(""); }}>Clear filters</button>}
          </div>
          <div className="table-scroll"><table className="legacy-table"><thead><tr><th>Team</th><th>Flagged components</th><th>Action required components</th><th>Verified patched components</th><th>Total components</th><th>CVEs: impacted / action required / verified patched</th></tr></thead><tbody>
            {teamSummary.map(row => <tr key={row.teamId || "unassigned"}><td><strong>{row.teamName}</strong></td><td>{metric(row.flagged)}</td><td>{metric(row.open)}</td><td>{metric(row.patched)}</td><td>{metric(row.total)}</td><td>{metric(row.impactedCves)} / {metric(row.actionRequiredCves)} / {metric(row.verifiedPatchedCves)}</td></tr>)}
          </tbody></table></div>
        </section>

        <div className="legacy-chart-grid">
          <section className="legacy-panel"><h2>Remediation status distribution</h2><div className="legacy-chart-caption"><strong>{metric(statusTotal)}</strong><span>unique current inventory components by action status · Click a bar to filter</span></div>
            <div className="legacy-status-chart">{statusSummary.length ? statusSummary.map(row => <button type="button" key={row.status} className={"legacy-status-row" + (statusFilter === row.status ? " is-selected" : "")} aria-pressed={statusFilter === row.status} onClick={() => setStatusFilter(current => current === row.status ? "" : row.status)}>
              <span className="legacy-status-name">{row.status}</span><span className="legacy-status-track"><i style={{ width: (row.count / maxStatus * 100) + "%" }} /></span><span className="legacy-status-value">{metric(row.count)}</span><span className="legacy-status-percent">{statusTotal ? (row.count / statusTotal * 100).toFixed(1) : "0.0"}%</span>
            </button>) : <div className="legacy-empty">No findings match the selected filters.</div>}</div>
            <div className="legacy-chart-caption"><strong>{metric(cveStatusTotal)}</strong><span>current inventory CVE records by remediation status</span></div>
            <div className="legacy-cve-status-breakdown">{cveStatusSummary.map(row => <span key={row.status}>{row.status}: {metric(row.count)}</span>)}</div>
          </section>
          <section className="legacy-panel"><h2>Impacts by team</h2>
            <div className="legacy-chart-summary"><div className="is-impacted"><span>Impacted / awaiting action</span><strong>{metric(impactedTotal)}</strong><small>Open, in progress, patch applied or awaiting verification</small></div>
              <div className="is-patched"><span>Verified patched</span><strong>{metric(verifiedTotal)}</strong><small>Confirmed by the latest inventory/CVE check</small></div></div>
            <div className="legacy-chart-legend"><span><i className="impacted-dot" />Impacted / pending</span><span><i className="patched-dot" />Verified patched</span></div>
            <div className="legacy-team-chart">{impactByTeam.length ? impactByTeam.map(row => <button type="button" key={row.teamId || "unassigned"} className={"legacy-team-chart-row" + (teamFilter === row.teamId ? " is-selected" : "")} aria-pressed={teamFilter === row.teamId} onClick={() => setTeamFilter(current => current === row.teamId ? "" : row.teamId)}>
              <span className="legacy-team-chart-name">{teamName(row.teamId)}<small>{metric(row.impacted + row.patched)} tracked findings</small></span>
              <span className="legacy-team-series"><span><small>Impacted</small><i><b className="is-impacted" style={{ width: (row.impacted / maxTeamValue * 100) + "%" }} /></i><strong>{metric(row.impacted)}</strong></span>
                <span><small>Patched</small><i><b className="is-patched" style={{ width: (row.patched / maxTeamValue * 100) + "%" }} /></i><strong>{metric(row.patched)}</strong></span></span>
            </button>) : <div className="legacy-empty">No impacted or verified-patched findings for the selected filters.</div>}</div>
          </section>
        </div>

        <section className="legacy-panel legacy-latest-findings">
          <div className="legacy-panel-heading"><div><h2>Latest impact findings</h2><p>One row per inventory component; the newest reported CVE is highlighted and older CVEs remain expandable.</p></div>
            <button className="legacy-link-button" type="button" onClick={() => onNavigate("results")}>View all →</button></div>
          <div className="legacy-watchlist-tools latest-findings-tools">
            {isElevated(user) && <label>Team <select value={latestTeamFilter} onChange={event => setLatestTeamFilter(event.target.value)}><option value="">All teams</option>{teams.map(team => <option key={team.id} value={team.id}>{team.name}</option>)}</select></label>}
            <label>Product <select value={latestProductFilter} onChange={event => setLatestProductFilter(event.target.value)}><option value="">All products</option>{latestProducts.map(product => <option key={product} value={product}>{product}</option>)}</select></label>
            <label>Action status <select value={latestStatusFilter} onChange={event => setLatestStatusFilter(event.target.value)}><option value="">All statuses</option>{latestStatuses.map(status => <option key={status} value={status}>{status}</option>)}</select></label>
            <label>Verdict <select value={latestVerdictFilter} onChange={event => setLatestVerdictFilter(event.target.value)}><option value="">All verdicts</option>{latestVerdicts.map(verdict => <option key={verdict} value={verdict}>{verdict}</option>)}</select></label>
            <label>Reported from <input type="date" value={latestDateFrom} max={latestDateTo || undefined} onChange={event => setLatestDateFrom(event.target.value)} /></label>
            <label>Reported to <input type="date" value={latestDateTo} min={latestDateFrom || undefined} onChange={event => setLatestDateTo(event.target.value)} /></label>
            <label>Sort by <select value={latestSort} onChange={event => setLatestSort(event.target.value)}>
              <option value="updated-desc">Recently updated</option><option value="updated-asc">Oldest updated</option>
              <option value="reported-desc">Reported date: Newest first</option><option value="reported-asc">Reported date: Oldest first</option>
              <option value="severity-desc">Severity: High to low</option><option value="severity-asc">Severity: Low to high</option>
              <option value="product-asc">Product: A–Z</option><option value="product-desc">Product: Z–A</option>
              <option value="team-asc">Team: A–Z</option><option value="team-desc">Team: Z–A</option>
              <option value="status-asc">Status: A–Z</option><option value="cve-asc">CVE: A–Z</option>
            </select></label>
            <button className="legacy-link-button" type="button" onClick={() => { setLatestTeamFilter(""); setLatestProductFilter(""); setLatestStatusFilter(""); setLatestVerdictFilter(""); setLatestDateFrom(""); setLatestDateTo(""); setLatestSort("updated-desc"); }}>Clear filters</button>
            <span className="legacy-updated-label">{latestComponentGroups.length} component(s) · {visibleLatestFindingCount} CVE finding(s)</span>
          </div>
          {latestFindings.length ? <div className="table-scroll"><table className="legacy-table"><thead><tr><th>CVE</th><th>Component</th><th>Product</th><th>Reported date</th><th>Severity</th><th>Assignment priority</th><th>Verdict</th><th>Team</th><th>Action status</th><th>Latest comment</th><th>Updated</th><th>Audit history</th></tr></thead><tbody>
            {latestComponentGroups.map(group => {
              const row = group.latest;
              const latestUpdate = group.latestUpdated || row;
              const componentStatus = group.remediationSummary;
              const expanded = expandedFindingId === row.id;
              const history = historyByFinding[row.id] || [];
              return <Fragment key={row.id}>
                <tr><td><button className="legacy-link-button" type="button" onClick={() => onNavigate("results")}>{row.cve || row.advisoryId || "—"}</button></td>
                  <td><strong>{row.component || "—"}</strong>
                    {componentStatus.cveCount > 1 && <details className="component-cve-expander"><summary>{componentStatus.cveCount} associated CVEs</summary>{group.rows.length < componentStatus.cveCount && <small>Showing {group.rows.length} recent CVEs here; the aggregate includes all {componentStatus.cveCount} findings.</small>}<ul>
                      {group.rows.map(item => <li key={item.id}><span>{item.cve || item.advisoryId || "Advisory"} · {item.publishedDate || item.reportedDate ? formatDate(item.publishedDate || item.reportedDate).split(",")[0] : "date unavailable"} · {item.severity || "Unrated"}</span><small>{item.status || "Open"} · {item.verdict || "Unknown"}</small></li>)}
                    </ul></details>}
                  </td><td>{row.product || "—"}</td><td>{row.publishedDate || row.reportedDate ? formatDate(row.publishedDate || row.reportedDate).split(",")[0] : "—"}</td><td>{row.severity || "—"}</td><td><StatusPill value={row.assignmentPriority || "Standard"} /></td><td><StatusPill value={row.verdict} /></td><td>{row.teamName || teamName(row.teamId)}</td>
                  <td><StatusPill value={componentStatus.status} /><small className="component-remediation-breakdown">{componentStatus.summaryText || "No CVE status recorded"}</small></td><td>{latestUpdate.notes || "—"}</td><td>{formatDate(latestUpdate.remediationUpdatedAt || latestUpdate.updatedAt || latestUpdate.identifiedAt)}</td>
                  <td><button className="legacy-link-button" type="button" aria-expanded={expanded} onClick={() => toggleFindingHistory(row)}>{expanded ? "Hide history" : "View history"}</button></td>
                </tr>
                {expanded && <tr key={row.id + "-audit"} className="legacy-history-row"><td colSpan={11}>
                  <section className="legacy-history-expanded" aria-label={"Audit history for " + (row.component || row.cve || row.advisoryId || row.id)}>
                    <div className="legacy-history-heading"><div><strong>Remediation audit history · {row.component || row.cve || row.advisoryId || row.id}</strong><p>Combined timeline across all {group.cveCount} CVE finding(s) for this inventory component.</p></div>
                      <span className="legacy-history-current">Component status <StatusPill value={componentStatus.status} /><small>{componentStatus.summaryText}</small></span>
                    </div>
                    {historyLoadingId === row.id ? <div className="legacy-empty">Loading audit history…</div>
                      : historyErrorByFinding[row.id] ? <div className="error-banner" role="alert">{historyErrorByFinding[row.id]}</div>
                      : history.length ? <div className="legacy-history-list">
                        {history.map((item, index) => {
                          const hasStatus = item.previousStatus !== undefined && item.previousStatus !== null && item.previousStatus !== ""
                            || item.status !== undefined && item.status !== null && item.status !== "";
                          return <article key={item.id || index}>
                            <div className="legacy-history-event-head"><strong>{item.event || item.action || "Remediation update"}</strong><time>{formatDate(item.changedAt || item.createdAt)}</time></div>
                            <p><b>CVE:</b> {item.cve || "Advisory"}</p>
                            <p><b>Status:</b> {hasStatus ? (item.previousStatus ? item.previousStatus + " → " : "") + (item.status || "Updated") : "Not recorded for this event"}</p>
                            {(item.previousAssignee !== undefined || item.newAssignee !== undefined) && <p><b>Assignee:</b> {item.previousAssignee || "Unassigned"} → {item.newAssignee || item.assignedTo || "Unassigned"}</p>}
                            {(item.previousVersion !== undefined || item.newVersion !== undefined) && <p><b>Inventory version:</b> {item.previousVersion || "Not recorded"} → {item.newVersion || "Not recorded"}</p>}
                            {item.patchedVersion && <p><b>Patched version:</b> {item.patchedVersion}</p>}
                            <p><b>Updated by:</b> {item.changedBy || "System"}{item.teamName ? " · " + item.teamName : ""}</p>
                            {(item.comment || item.reason) && <p className="legacy-history-comment">{item.comment || item.reason}</p>}
                          </article>;
                        })}
                      </div> : <div className="legacy-empty">No audit events have been recorded for this finding yet.</div>}
                  </section>
                </td></tr>}
              </Fragment>;
            })}
          </tbody></table></div> : <div className="legacy-empty">No impact findings to display. Findings will appear here when the assessment matches an advisory to inventory.</div>}
        </section>
      </>}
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

