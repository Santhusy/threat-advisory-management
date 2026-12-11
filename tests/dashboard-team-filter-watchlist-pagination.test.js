'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { readFrontendSource, readServerSource } = require('./helpers/application-source');

test('React dashboard limits the watchlist to high-risk entries and supports pagination and sorting', () => {
  const app = readFrontendSource();
  const server = readServerSource();
  for (const marker of [
    'High-risk CVE / EPSS watchlist',
    'watchPageSize', 'watchPage', 'setWatchPage',
    'EPSS: High to low', 'EPSS: Low to high',
    'CVSS: High to low', 'CVSS: Low to high',
    'High EPSS', 'Critical', 'High'
  ]) assert.ok(app.includes(marker), 'Missing React dashboard watchlist behavior: ' + marker);
  assert.ok(app.includes('api("/api/dashboard-summary"'));
  assert.ok(server.includes('watchlist:highRisk.slice(0,500)'));
  assert.ok(app.includes('EPSS is a probability signal, not proof of exploitation'));
});

test('Latest Impact Findings are filterable by team and action status', () => {
  const app = readFrontendSource();
  assert.ok(app.includes('const [teamFilter, setTeamFilter] = useState("")'));
  assert.ok(app.includes('setTeamFilter('));
  assert.ok(app.includes('statusFilter'));
  assert.ok(app.includes('verdictFilter'));
  assert.ok(app.includes('Latest impact findings'));
  assert.ok(app.includes('All teams'));
  assert.ok(app.includes('teamStatusSummary'));
});


test('Latest impact findings scopes Team filter to elevated users and keeps Product filter available to team users', () => {
  const app = readFrontendSource();
  assert.ok(app.includes('{isElevated(user) && <label>Team <select value={latestTeamFilter}'));
  assert.ok(app.includes('<label>Product <select value={latestProductFilter}'));
  assert.ok(app.includes('function isElevated(user)'));
  assert.ok(app.includes('const latestFindings = latestFindingBase.filter(row =>'));
  assert.ok(app.includes('teamStatusSummary'));
});


test('Latest impact findings toolbar has responsive spacing, separated count, and consistent select focus styling', () => {
  const app = readFrontendSource();
  const styles = require('./helpers/application-source').readStyles();
  assert.ok(app.includes('className="legacy-watchlist-tools latest-findings-tools"'));
  assert.ok(styles.includes('.legacy-watchlist-tools.latest-findings-tools{'));
  assert.ok(styles.includes('flex-wrap:wrap'));
  assert.ok(styles.includes('gap:12px 16px'));
  assert.ok(styles.includes('.latest-findings-tools .legacy-updated-label'));
  assert.ok(styles.includes('margin-left:auto'));
  assert.ok(styles.includes('select:focus-visible'));
  assert.ok(styles.includes('@media(max-width:650px)'));
  assert.ok(styles.includes('html[data-theme="dark"] .latest-findings-tools'));
});

test('shared panel headings do not introduce an unnecessary bottom margin', () => {
  const styles = require('./helpers/application-source').readStyles();
  assert.ok(styles.includes('.legacy-panel-heading h2{margin:0}'));
});


test('Dashboard includes a distinct N/A components KPI counted by unique inventory component', () => {
  const app = readFrontendSource();
  const server = readServerSource();
  assert.ok(app.includes('<label>N/A components</label><strong>{metric(summary.naComponents)}</strong>'));
  assert.ok(app.includes('{[1, 2, 3, 4, 5, 6, 7].map(item =>'));
  assert.ok(server.includes('const currentInventoryIds=new Set([...inventory,...onPremInventory]'));
  assert.ok(server.includes('currentInventoryIds.has(inventoryId)'));
  assert.ok(server.includes("String(row.status||'').trim().toUpperCase()==='N/A'"));
  assert.ok(server.includes(".map(row=>'inventory:'+String(row.inventoryItemId).trim())"));
  assert.ok(server.includes('Historical/orphaned results remain available in Impact Results'));
  assert.ok(server.includes('const currentInventoryById=new Map([...inventory,...onPremInventory]'));
  assert.ok(server.includes('const findingsByInventory=new Map()'));
  assert.ok(server.includes('const summary=summarizeComponentRemediation(componentFindings)'),
    'remediation distribution must aggregate every CVE for the current component');
  assert.ok(server.includes('componentRemediationSummaryByInventory.set(inventoryId,summary)'));
  assert.ok(server.includes('componentRemediationSummary:summary'),
    'the bounded recent-findings list must carry the full component aggregate');
});


test('dashboard impact KPIs and team summaries count unique components while retaining CVE findings', () => {
  const server = readServerSource();
  const frontend = readFrontendSource();
  assert.ok(server.includes('const uniqueComponentCount=rows=>new Set(rows.map(componentKey)).size'));
  assert.ok(server.includes("impacted:new Set([...findingsByInventory].filter(([,componentFindings])=>"));
  assert.ok(server.includes("needsReview:new Set([...findingsByInventory].filter(([,componentFindings])=>"));
  assert.ok(server.includes("componentFindings.length>0&&componentFindings.every(row=>String(row.status||'').trim().toLowerCase()==='verified patched')"),
    'a component is counted as Verified Patched only when every linked CVE is verified patched');
  assert.ok(server.includes("componentFindings.some(row=>['patch applied','validation pending'].includes(String(row.status||'').trim().toLowerCase()))"));
  assert.ok(server.includes("item.componentKeys.add('inventory:'+inventoryId)"));
  assert.ok(server.includes("return component?'component:'+product+'|'+component"));
  assert.ok(server.includes('advisories:advisories.length'));
  assert.ok(server.includes('let recentResults=[...results]'), 'recent findings are enriched with the complete component remediation aggregate');
  assert.ok(frontend.includes('Latest impact findings'));
  assert.ok(frontend.includes('CVE</th><th>Component</th>'));
});


test('sign out clears local session and renders login before the server logout request completes', () => {
  const app = readFrontendSource();
  const logoutIndex = app.indexOf('const handleLogout = useCallback((reason = "") =>');
  assert.ok(logoutIndex >= 0, 'logout handler should not await the server request');
  const logoutEnd = app.indexOf('  }, []);', logoutIndex);
  const logout = app.slice(logoutIndex, logoutEnd);
  const localClearIndex = logout.indexOf('clearToken();');
  const userClearIndex = logout.indexOf('setUser(null);');
  const serverRequestIndex = logout.indexOf('api("/api/logout"');
  assert.ok(localClearIndex >= 0 && userClearIndex >= 0 && serverRequestIndex >= 0);
  assert.ok(localClearIndex < serverRequestIndex, 'local token must be cleared before server logout');
  assert.ok(userClearIndex < serverRequestIndex, 'login screen must render before server logout completes');
  assert.ok(logout.includes('void api("/api/logout", { method: "POST", body: {} }).catch(() => {});'));
  assert.ok(logout.includes('setMobileNavOpen(false);'));
  assert.ok(logout.includes('setNotificationOpen(false);'));
});


test('manual sign-out does not pass a React click event into the login page error message', () => {
  const app = readFrontendSource();
  assert.ok(app.includes('onClick={() => handleLogout()}>Sign out</button>'),
    'sign-out click must call the handler without forwarding the React event');
  assert.ok(app.includes('const logoutMessage = typeof reason === "string" ? reason : "";'),
    'logout UI message must only contain renderable string reasons');
  assert.ok(app.includes('setBootError(logoutMessage);'));
});


test('remediation status distribution counts unique current inventory components once per status', () => {
  const server = readServerSource();
  const app = readFrontendSource();
  assert.ok(server.includes('if(!inventoryId||!currentInventoryById.has(inventoryId))continue'));
  assert.ok(server.includes("item.componentKeys.add('inventory:'+inventoryId)"));
  assert.ok(server.includes('componentKeys:[...componentKeys],count:componentKeys.size'));
  assert.ok(app.includes('const componentKeys = new Set()'));
  assert.ok(app.includes('(row.componentKeys || []).forEach(key => componentKeys.add(key))'));
  assert.ok(app.includes('unique current inventory components by action status'));
});


test('Dashboard groups CVE findings by inventory component and retains an expandable CVE list', () => {
  const app = readFrontendSource();
  assert.ok(app.includes('function groupFindingsByComponent(rows)'));
  assert.ok(app.includes('latestComponentGroups.map(group =>'));
  assert.ok(app.includes('group.cveCount > 1'));
  assert.ok(app.includes('older CVEs remain expandable'));
  assert.ok(app.includes('function summarizeComponentRemediation(rows)'));
  assert.ok(app.includes('componentStatus.status'));
  assert.ok(app.includes('componentStatus.summaryText'));
  assert.ok(app.includes('row.componentRemediationSummary)?.componentRemediationSummary'));
  assert.ok(app.includes('componentStatus.cveCount > 1'));
  assert.ok(app.includes('Showing {group.rows.length} recent CVEs here'));
});

test('Impact Results defaults to component groups and retains individual CVE management view', () => {
  const modules = readFrontendSource();
  assert.ok(modules.includes('const [showIndividualFindings, setShowIndividualFindings] = useState(false)'));
  assert.ok(modules.includes('const displayedFindings = showIndividualFindings ? result.items : componentGroups.map(group => ({'));
  assert.ok(modules.includes('status: group.latest?.status || "Open"'));
  assert.ok(modules.includes('componentSummary: group.remediationSummary'));
  assert.ok(modules.includes('isComponentGroup: group.cveCount > 1'));
  assert.ok(modules.includes('Group by component'));
  assert.ok(modules.includes('Show individual CVEs'));
  assert.ok(modules.includes('[...(componentGroups.find(group => group.latest.id === row.id)?.rows || []), ...(row.componentBackgroundFindings || [])].map(item =>'),
    'the component expander must include both the grouped CVEs and additional background findings');
  assert.ok(modules.includes('item.discoveryReviewStatus === "New"'),
    'newly discovered CVEs must be visibly identified for owner review');
  assert.ok(modules.includes('markDiscoveryReviewed(item)'),
    'owners must be able to mark each newly discovered CVE as reviewed');
  assert.ok(modules.includes('new to review'),
    'the component expander must show the count of newly discovered CVEs awaiting review');
});


test('component remediation status aggregates all CVEs and limits edits to the primary active assignment', () => {
  const modules = readFrontendSource();
  const server = readServerSource();
  assert.ok(modules.includes('const latestUpdated = [...ordered].sort((a, b) =>'));
  assert.ok(modules.includes('status: group.latest?.status || "Open"'));
  assert.ok(modules.includes('componentSummary: group.remediationSummary'));
  assert.ok(modules.includes('row.isComponentGroup ? <div><StatusTag value={row.componentSummary.status} />'));
  assert.ok(modules.includes('row.isComponentView && !row.isPrimaryRemediationAssignment'));
  assert.ok(modules.includes('activeCycleFindingIds'));
  assert.ok(modules.includes('Component remediation cycle updated'));
  assert.ok(server.includes('const findingsByInventory=new Map()'));
  assert.ok(server.includes('const summary=summarizeComponentRemediation(componentFindings)'));
  assert.ok(server.includes('for(const [inventoryId,componentFindings] of findingsByInventory)'));
  assert.ok(server.includes("item.componentKeys.add('inventory:'+inventoryId)"));
});


test('Impact Results component view aggregates the complete CVE set before pagination and filtering', () => {
  const server = readServerSource();
  const modules = readFrontendSource();
  assert.ok(server.includes('scopedResults=teamScopedResults(a.user)'));
  assert.ok(server.includes('while(allRows.length<totalRows'));
  assert.ok(server.includes('prioritizeComponentRemediation(scopedResults,{isActionableVerdict})'));
  assert.ok(server.includes('componentRemediationSummary:summary'));
  assert.ok(server.includes('componentBackgroundFindings:ordered.filter'));
  assert.ok(modules.includes('row.componentRemediationSummary)?.componentRemediationSummary'));
  assert.ok(modules.includes('cveCount: remediationSummary.cveCount || ordered.length'));
  assert.ok(modules.includes('view: showIndividualFindings ? \'individual\' : \'component\''));
});
