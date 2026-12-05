'use strict';

const fs = require('node:fs');
const path = require('node:path');

const htmlFile = path.join(process.cwd(), 'public', 'index.html');
let html = fs.readFileSync(htmlFile, 'utf8');

const marker = 'threavise-enterprise-ui-v1';
if (html.includes(marker)) {
  console.log('Threavise enterprise UI refinement already applied.');
  process.exit(0);
}

// The short post-login welcome banner is intentionally omitted from the
// application workspace. Product branding remains in the sidebar and login.
html = html
  .replace(/<section class="threavise-welcome"[\s\S]*?<\/section>/, '')
  .replace(/<style id="threavise-dashboard-welcome-styles">[\s\S]*?<\/style>/, '')
  .replace(/<script id="threavise-personalized-welcome">[\s\S]*?<\/script>/, '')
  .replace(/<!--\s*threavise-dashboard-welcome-v5\s*-->/g, '');

const style = `
<style id="threavise-enterprise-design-system">
:root {
  --bg: #f5f7fa;
  --panel: #ffffff;
  --surface: #f8fafc;
  --ink: #1f2937;
  --muted: #64748b;
  --line: #e2e8f0;
  --nav: #172338;
  --blue: #2563eb;
  --accent: #2563eb;
  --radius-sm: 6px;
  --radius-md: 8px;
  --radius-lg: 12px;
  --shadow-sm: 0 1px 2px rgba(15, 23, 42, .04);
  --shadow-md: 0 4px 12px rgba(15, 23, 42, .07);
  --shadow-lg: 0 18px 48px rgba(15, 23, 42, .18);
  --focus: 0 0 0 3px rgba(37, 99, 235, .18);
}
html { scroll-behavior: smooth; }
body {
  background: var(--bg) !important;
  color: var(--ink);
  font-family: Inter, "Segoe UI", -apple-system, BlinkMacSystemFont, sans-serif;
  letter-spacing: normal;
}
h1, h2, h3, #title, .threavise-wordmark {
  font-family: Inter, "Segoe UI", -apple-system, BlinkMacSystemFont, sans-serif;
  letter-spacing: -.025em;
}
button, input, select, textarea { font: inherit; }

#app.shell {
  grid-template-columns: 252px minmax(0, 1fr);
  min-height: 100vh;
}
.side {
  background: #172338 !important;
  border-right: 1px solid #26354b;
  box-shadow: none !important;
  padding: 20px 14px;
}
.threavise-wordmark > span {
  background: none !important;
  color: #8fc5ff !important;
}
.threavise-sidebar-brand small {
  color: #9aabc2;
  letter-spacing: 1.25px;
}
.side-toggle {
  border-radius: 7px;
  background: #223149;
  border: 1px solid #35465f;
  box-shadow: none;
}
.nav {
  gap: 3px;
  margin-top: 24px;
}
.nav button {
  min-height: 39px;
  padding: 9px 11px;
  border: 1px solid transparent;
  border-radius: 6px;
  color: #c4cfdd;
  font-size: 12px;
  font-weight: 560;
  transition: background-color .14s ease, color .14s ease, border-color .14s ease;
}
.nav button:hover {
  transform: none !important;
  background: #223149;
  border-color: #33455f;
  color: #ffffff;
}
.nav button.active {
  background: #263d5c;
  border-color: #36557c;
  color: #ffffff;
  box-shadow: inset 3px 0 #60a5fa !important;
}
.nav .nav-group,
.nav .nav-group:has(.active) {
  background: transparent;
  border-color: transparent;
  border-radius: 7px;
}
.nav .nav-subitem {
  min-height: 35px;
  border-radius: 5px;
  color: #b5c2d3;
}
.nav .nav-subitem.active {
  background: #263d5c;
  color: #ffffff;
}

.main { min-width: 0; min-height: 100vh; }
.top {
  height: 64px;
  background: #ffffff !important;
  border-bottom: 1px solid var(--line);
  box-shadow: none !important;
  backdrop-filter: none !important;
  -webkit-backdrop-filter: none !important;
  padding: 0 28px;
}
#title {
  color: #263449;
  font-size: 14px;
  font-weight: 650;
}
.userchip {
  border: 1px solid var(--line);
  border-radius: 7px;
  background: #ffffff;
  font-weight: 600;
}
.content {
  width: 100%;
  max-width: 1760px;
  padding: 24px 28px 40px;
}
.page > .head {
  position: relative;
  top: auto;
  min-height: 0;
  margin: 0 0 20px;
  padding: 0 0 16px;
  background: transparent !important;
  border-bottom: 1px solid var(--line);
  backdrop-filter: none !important;
  -webkit-backdrop-filter: none !important;
}
.page > .head h1 {
  color: #1e293b;
  font-size: 22px;
  font-weight: 680;
  letter-spacing: -.45px;
}
.page > .head .sub {
  max-width: 760px;
  color: #64748b;
  font-size: 12px;
  line-height: 1.55;
}
.page > .head .actions { gap: 8px; }

.cards {
  gap: 12px;
  margin-bottom: 16px;
}
.card, .panel {
  min-width: 0;
  padding: 17px;
  background: #ffffff;
  border: 1px solid var(--line);
  border-radius: 9px;
  box-shadow: none !important;
}
.card {
  transition: border-color .14s ease, background-color .14s ease;
}
.card::before { display: none !important; content: none !important; }
.card:hover {
  transform: none !important;
  border-color: #cbd5e1;
  box-shadow: none !important;
}
.card label {
  color: #64748b;
  font-size: 11px;
  font-weight: 600;
}
.metric {
  margin-top: 7px;
  color: #172338;
  font-size: 27px;
  font-weight: 700;
  letter-spacing: -.7px;
  font-variant-numeric: tabular-nums;
}
.panel { padding: 18px; }
.panel h2 {
  margin: 0 0 14px;
  color: #263449;
  font-size: 14px;
  font-weight: 650;
  letter-spacing: -.15px;
}
.empty {
  padding: 34px 18px;
  background: #fafbfd;
  border: 1px dashed #cbd5e1;
  border-radius: 8px;
  color: #64748b;
}

.btn {
  min-height: 36px;
  padding: 8px 12px;
  border: 1px solid #cbd5e1;
  border-radius: 6px;
  background: #ffffff;
  color: #334155;
  font-size: 12px;
  font-weight: 600;
  box-shadow: none !important;
  transition: background-color .14s ease, border-color .14s ease, color .14s ease;
}
.btn:hover:not(:disabled) {
  transform: none !important;
  background: #f8fafc;
  border-color: #94a3b8;
  box-shadow: none !important;
}
.btn:active:not(:disabled) { transform: none !important; }
.btn.primary {
  background: #2563eb;
  border-color: #2563eb;
  color: #ffffff;
  box-shadow: none !important;
}
.btn.primary:hover:not(:disabled) {
  background: #1d4ed8;
  border-color: #1d4ed8;
  box-shadow: none !important;
}
.btn.danger { color: #b42318; }
.btn:disabled { opacity: .55; cursor: not-allowed; }

input, select, textarea {
  min-height: 38px;
  padding: 8px 10px;
  border: 1px solid #cbd5e1;
  border-radius: 6px;
  background: #ffffff;
  color: #1f2937;
  font-size: 12px;
  box-shadow: none;
}
textarea { min-height: 88px; }
input:hover, select:hover, textarea:hover { border-color: #94a3b8; }
input:focus, select:focus, textarea:focus {
  outline: none;
  border-color: #3b82f6;
  box-shadow: var(--focus);
}
/* Compact native checkboxes: preserve familiar click behavior and a clear checked state. */
input[type="checkbox"] {
  appearance: auto;
  -webkit-appearance: checkbox;
  width: 14px;
  min-width: 14px;
  height: 14px;
  min-height: 14px;
  margin: 0 7px 0 0;
  padding: 0;
  border: 1px solid #94a3b8;
  border-radius: 3px;
  accent-color: #2563eb;
  vertical-align: -2px;
  cursor: pointer;
  box-shadow: none;
}
input[type="checkbox"]:focus-visible {
  outline: 2px solid #60a5fa;
  outline-offset: 2px;
}
input[type="checkbox"]:disabled {
  opacity: .55;
  cursor: not-allowed;
}
html[data-theme="dark"] input[type="checkbox"] {
  accent-color: #60a5fa;
}

.field label {
  margin-bottom: 6px;
  color: #475569;
  font-size: 11px;
  font-weight: 600;
}
.notice {
  border: 1px solid #dbeafe;
  border-radius: 7px;
  background: #eff6ff;
  color: #1e40af;
}
.pill { border-radius: 5px; letter-spacing: 0; }

.tablewrap {
  overflow: auto;
  border: 1px solid var(--line);
  border-radius: 8px;
  background: #ffffff;
  box-shadow: none;
}
.tablewrap table {
  width: 100%;
  border-collapse: separate;
  border-spacing: 0;
}
.tablewrap th {
  padding: 10px 12px;
  background: #f8fafc;
  color: #475569;
  font-size: 10px;
  font-weight: 650;
  letter-spacing: .025em;
  text-align: left;
  white-space: nowrap;
}
.tablewrap td {
  padding: 10px 12px;
  border-bottom: 1px solid #edf1f5;
  color: #334155;
  font-size: 11px;
  line-height: 1.5;
}
.tablewrap tbody tr:last-child td { border-bottom: 0; }
.tablewrap tbody tr:hover { background: #f8fafc; }
.toolbar { gap: 8px; margin-bottom: 12px; }

.modalback, .authback {
  backdrop-filter: blur(2px);
  -webkit-backdrop-filter: blur(2px);
}
.modal {
  border: 1px solid #dbe2ea;
  border-radius: 12px;
  box-shadow: 0 16px 42px rgba(15, 23, 42, .2);
}
.modalfoot { background: #ffffff; }

.module-tabs {
  display: flex;
  gap: 4px;
  margin: 0 0 17px;
  padding: 0;
  border: 0;
  border-bottom: 1px solid var(--line);
  border-radius: 0;
  background: transparent;
}
.module-tab {
  min-height: 38px;
  margin-bottom: -1px;
  padding: 8px 13px;
  border: 0;
  border-bottom: 2px solid transparent;
  border-radius: 0;
  background: transparent;
  color: #64748b;
  font-size: 12px;
  font-weight: 600;
}
.module-tab:hover { background: #f8fafc; }
.module-tab.active {
  background: transparent;
  border-color: transparent transparent #2563eb;
  color: #1d4ed8;
  box-shadow: none;
}

.threavise-login-brand {
  border-bottom: 1px solid var(--line);
}
.threavise-login-brand .threavise-wordmark { color: #1e293b; }
.threavise-login-brand .threavise-tagline { color: #64748b; }
.threavise-tagline i { color: #64748b; }
.authback {
  background: #f1f5f9 !important;
}
.authbox {
  border: 1px solid #e2e8f0;
  border-radius: 12px;
  background: #ffffff;
  box-shadow: 0 12px 36px rgba(15, 23, 42, .1);
}
.authbox h1 { color: #1e293b; }

#toastHost { gap: 8px; }
.ui-toast {
  border: 1px solid #e2e8f0;
  border-radius: 8px;
  box-shadow: 0 8px 24px rgba(15, 23, 42, .14);
}
:focus-visible {
  outline: 2px solid #3b82f6;
  outline-offset: 2px;
}
.skip-link { z-index: 15050; }

html[data-theme="dark"] {
  --bg: #0f172a;
  --panel: #172235;
  --surface: #1e2c42;
  --ink: #e2e8f0;
  --muted: #a7b4c6;
  --line: #2d3b50;
  --nav: #0b1423;
  --blue: #60a5fa;
  --accent: #60a5fa;
}
html[data-theme="dark"] body { background: var(--bg) !important; color: var(--ink); }
html[data-theme="dark"] .side { background: #0b1423 !important; border-color: #26364d; }
html[data-theme="dark"] .top { background: #111c2e !important; border-color: var(--line); }
html[data-theme="dark"] #title,
html[data-theme="dark"] .page > .head h1,
html[data-theme="dark"] .panel h2 { color: #e2e8f0; }
html[data-theme="dark"] .page > .head .sub { color: #a7b4c6; }
html[data-theme="dark"] .card,
html[data-theme="dark"] .panel,
html[data-theme="dark"] .modal,
html[data-theme="dark"] .authbox {
  background: var(--panel);
  border-color: var(--line);
  color: var(--ink);
}
html[data-theme="dark"] .metric { color: #f1f5f9; }
html[data-theme="dark"] .btn:not(.primary) {
  background: #1e2c42;
  border-color: #3b4d66;
  color: #e2e8f0;
}
html[data-theme="dark"] .btn:not(.primary):hover { background: #263750; }
html[data-theme="dark"] input,
html[data-theme="dark"] select,
html[data-theme="dark"] textarea {
  background: #111c2e;
  border-color: #3b4d66;
  color: #e2e8f0;
}
html[data-theme="dark"] .tablewrap { background: #172235; border-color: var(--line); }
html[data-theme="dark"] .tablewrap th { background: #1e2c42; color: #cbd5e1; }
html[data-theme="dark"] .tablewrap td { color: #d5deeb; border-color: #2b3a50; }
html[data-theme="dark"] .tablewrap tbody tr:hover { background: #1e2d43; }
html[data-theme="dark"] .module-tabs { border-color: var(--line); }
html[data-theme="dark"] .module-tab { color: #a7b4c6; }
html[data-theme="dark"] .module-tab:hover { background: #1e2c42; }
html[data-theme="dark"] .module-tab.active { color: #93c5fd; border-bottom-color: #60a5fa; }
html[data-theme="dark"] .authback { background: #0b1423 !important; }
html[data-theme="dark"] .authbox h1,
html[data-theme="dark"] .threavise-login-brand .threavise-wordmark { color: #e2e8f0; }
html[data-theme="dark"] .threavise-login-brand .threavise-tagline { color: #a7b4c6; }

@media (max-width: 1050px) {
  .content { padding: 21px 20px 34px; }
}
@media (max-width: 950px) {
  .top { padding: 0 16px; }
  .content { padding: 20px 18px 32px; }
}
@media (max-width: 600px) {
  .top { min-height: 60px; height: auto; padding: 8px 11px; }
  .content { padding: 15px 11px 26px; }
  .page > .head { margin-bottom: 15px; padding-bottom: 13px; }
  .page > .head h1 { font-size: 20px; }
  .cards { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }
  .card { padding: 12px; }
  .metric { font-size: 24px; }
  .panel { padding: 14px; }
  .module-tabs { overflow-x: auto; flex-wrap: nowrap; }
  .module-tab { flex: 0 0 auto; }
  .toolbar { align-items: stretch; }
  .modal { padding: 17px; }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after {
    animation-duration: .01ms !important;
    animation-iteration-count: 1 !important;
    transition-duration: .01ms !important;
    scroll-behavior: auto !important;
  }
}
</style>`;

if (!html.includes('id="threavise-enterprise-design-system"')) {
  if (!html.includes('</head>')) throw new Error('Could not locate the document head for enterprise UI styles.');
  html = html.replace('</head>', style + '</head>');
}

html += '\n<!-- ' + marker + ' -->';
fs.writeFileSync(htmlFile, html);

const required = [
  'id="threavise-enterprise-design-system"',
  'id="appSidebar"',
  'id="mobileMenuToggle"',
  'id="mobileNavBackdrop"',
  'id="threavise-mobile-navigation"',
  'id="dashboard"',
  'id="products"',
  'id="teams"',
  'id="configurations"',
  'id="invTable"',
  'function showModuleTab(parent,tab)'
];
const missing = required.filter(value => !html.includes(value));
if (missing.length) throw new Error('Enterprise UI refinement is incomplete: ' + missing.join(', '));
if (/class="threavise-welcome"/.test(html) ||
    /id="threavise-personalized-welcome"/.test(html) ||
    /threavise-dashboard-welcome-v5/.test(html)) {
  throw new Error('The decorative login welcome banner was not removed.');
}
if (!html.includes('Beyond Detection') && !html.includes('threavise-login-brand')) {
  throw new Error('Core Threavise product branding is missing.');
}
console.log('Applied the Threavise enterprise UI refinement without changing application workflows.');
