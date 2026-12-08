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
  assert.ok(server.includes("naComponents:new Set(results.filter(row=>String(row.status||'').trim().toUpperCase()==='N/A')"));
  assert.ok(server.includes("if(inventoryId)return 'inventory:'+inventoryId"));
  assert.ok(server.includes("return productId||componentId?'component:'"));
});


test('dashboard impact KPIs and team summaries count unique components while retaining CVE findings', () => {
  const server = readServerSource();
  const frontend = readFrontendSource();
  assert.ok(server.includes('const uniqueComponentCount=rows=>new Set(rows.map(componentKey)).size'));
  assert.ok(server.includes("impacted:uniqueComponentCount(results.filter(row=>String(row.verdict||'').toUpperCase()==='IMPACTED'))"));
  assert.ok(server.includes("needsReview:uniqueComponentCount(results.filter(row=>['LIKELY IMPACTED','VERIFY MATCH'].includes(String(row.verdict||'').toUpperCase())))"));
  assert.ok(server.includes('item.componentKeys.add(componentKey(row))'));
  assert.ok(server.includes("if(component)return 'component:'+product+'|'+component"));
  assert.ok(server.includes("advisories:new Set(results.map(row=>String(row.cve||row.advisoryId||'').trim().toUpperCase()).filter(Boolean)).size"));
  assert.ok(server.includes('const recentGroups=new Map()'));
  assert.ok(frontend.includes('Latest impact findings'));
  assert.ok(frontend.includes('CVE</th><th>Component</th>'));
});


test('dashboard summary scopes standard users while Admin and Super Admin retain global access', () => {
  const server = readServerSource();
  const app = readFrontendSource();
  assert.ok(server.includes("String(row.assignedTo||'')===signedInUserId"));
  assert.ok(server.includes("const isElevated=['admin','superadmin'].includes(String(a.user?.role||'').toLowerCase())"));
  assert.ok(server.includes("const assignedResults=isElevated?allResults:allResults.filter"));
  assert.ok(server.includes("if(!isElevated){"));
  assert.ok(server.includes('const recentGroups=new Map()'));
  assert.ok(server.includes('const key=productKey+\'|\'+componentKey'));
  assert.ok(server.includes('cves:cve?[cve]:[]'));
  assert.ok(server.includes("new Set(results.map(row=>String(row.cve||row.advisoryId||'').trim().toUpperCase()).filter(Boolean)).size"));
  assert.ok(app.includes('Assigned CVEs'));
  assert.ok(app.includes('{latestFindings.length} component(s)'));
  assert.equal(app.includes('row.cves.length - 1'), false);
});

test('dashboard component identity prefers product and component over per-finding inventory IDs', () => {
  const server = readServerSource();
  assert.ok(server.includes("if(component)return 'component:'+product+'|'+component"));
  assert.ok(server.includes("String(row.spocId||'')===signedInUserId"));
});


test('Latest impact findings displays one component row without CVE labels or counts', () => {
  const app = readFrontendSource();
  const start = app.indexOf('<section className="legacy-panel legacy-latest-findings">');
  assert.ok(start >= 0);
  const section = app.slice(start, start + 9000);
  assert.ok(section.includes('<th>Component</th>'));
  assert.equal(section.includes('row.cves'), false);
  assert.equal(section.includes('more CVE'), false);
  assert.equal(section.includes('row.cve || row.advisoryId'), false);
});


test('Findings Register groups CVEs by team, product and component before pagination', () => {
  const server = readServerSource();
  const frontend = readFrontendSource();
  assert.ok(server.includes("team+'|product:'+product+'|component:'+component"));
  assert.ok(server.includes("findings,findingCount"));
  assert.ok(server.includes("group.findings.some(row=>[row.cve,row.advisoryId,row.component,row.product,row.matched]"));
  assert.ok(server.includes("grouped.slice((page-1)*pageSize,page*pageSize)"));
  assert.ok(frontend.includes('row.cves?.length'));
  assert.ok(frontend.includes('row.findings?.[0]'));
  assert.ok(frontend.includes('View individual findings'));
  assert.ok(frontend.includes('saveRow(finding)'));
  assert.ok(frontend.includes('showDetails(finding)'));
});


test('Admin and Super Admin dashboards retain global advisories, inventory, and feed refresh visibility', () => {
  const server = readServerSource();
  const app = readFrontendSource();
  assert.ok(server.includes("const isElevated=['admin','superadmin'].includes(String(a.user?.role||'').toLowerCase())"));
  assert.ok(server.includes('const assignedResults=isElevated?allResults:allResults.filter'));
  assert.ok(server.includes('feedStatus:feedStatus?'));
  assert.ok(server.includes('feedHistory,'));
  assert.ok(app.includes('Threat feed refresh'));
  assert.ok(app.includes('Recent feed activity'));
  assert.ok(app.includes('data.feedStatus?.lastCompletedAt'));
});


test('High-risk CVE / EPSS watchlist uses global advisories for every role without widening inventory scope', () => {
  const server = readServerSource();
  const app = readFrontendSource();
  assert.ok(server.includes('const watchlistAdvisories=Array.isArray(db.advisories)?db.advisories:advisories'));
  assert.ok(server.includes('watchlistAdvisories.forEach(row=>'));
  assert.ok(server.includes('results.forEach(row=>'));
  assert.ok(app.includes('High-risk CVE / EPSS watchlist'));
  assert.ok(!app.includes('{isElevated(user) && <section className="legacy-panel legacy-watchlist-panel">'));
});


test('dashboard summary uses the shared elevated-role check for on-prem inventory', () => {
  const server = readServerSource();
  const start = server.indexOf("if(req.method==='GET'&&u.pathname==='/api/dashboard-summary')");
  const end = server.indexOf("if(req.method==='GET'&&u.pathname==='/api/", start + 1);
  const route = server.slice(start, end < 0 ? undefined : end);
  assert.ok(route.includes("const isElevated=['admin','superadmin'].includes(String(a.user?.role||'').toLowerCase())"));
  assert.match(route, /const onPremInventory=[\s\S]*?filter\(row=>\s*isElevated\|\|/);
  assert.equal(route.includes('isSuperAdmin'), false);
});

test('dashboard latest findings sort helper is initialized before sorting and logout returns to login immediately', () => {
  const app = readFrontendSource();
  const helperIndex = app.indexOf('const teamName = id => teams.find');
  const sortIndex = app.indexOf('const latestFindings = latestFindingBase.filter');
  assert.ok(helperIndex >= 0 && sortIndex >= 0 && helperIndex < sortIndex,
    'teamName must be initialized before the latest findings sort callback can execute');
  const logoutIndex = app.indexOf('const handleLogout = useCallback((reason = "") =>');
  const logoutEnd = app.indexOf('  }, []);', logoutIndex);
  const logout = app.slice(logoutIndex, logoutEnd);
  assert.ok(logout.indexOf('clearToken();') < logout.indexOf('api("/api/logout"'),
    'local credentials must be cleared before the server logout request');
  assert.ok(logout.indexOf('setUser(null);') < logout.indexOf('api("/api/logout"'),
    'the login page must render without waiting for the server logout request');
});
