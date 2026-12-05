#!/usr/bin/env bash
set -euo pipefail
ARCHIVE="application-source.zip"
if [[ ! -f "$ARCHIVE" && -f "application-source.zip.zip" ]]; then
  ARCHIVE="application-source.zip.zip"
fi
if [[ ! -f "$ARCHIVE" ]]; then
  echo "Missing application-source.zip. Upload the v4.8.1 source ZIP to the repository root."
  exit 1
fi
rm -rf .app-unpack
mkdir .app-unpack
unzip -q "$ARCHIVE" -d .app-unpack
if [[ ! -f .app-unpack/work479/server.js || ! -f .app-unpack/work479/public/index.html ]]; then
  echo "The source ZIP does not contain the expected work479 application files."
  exit 1
fi
cp -a .app-unpack/work479/. .
rm -rf .app-unpack
node team-impact-comparison-chart.js
node harden-for-hosting.js
gzip -dc patch-version-verification.js.gz > .patch-version-verification.js
node .patch-version-verification.js
node team-remediation-ownership.js
node inventory-auto-update.js
node remediation-workflow-fix.js
node team-impact-comparison-chart.js
node feed-refresh-and-page-live-update.js
node set-feed-refresh-15m.js
node hybrid-auth-superadmin.js
node auth-config-backend.js
node auth-config-ui.js
node configurations-auth-only.js
node navigation-module-grouping.js
node impact-email-notifications.js
node remediation-audit-trail.js
node remediation-lifecycle-expand.js
node impact-watchlist-scanner-refresh.js
node dashboard-team-filter-watchlist-pagination.js
node team-scoped-access-feed-status-watchlist-ui.js
node team-scoped-access-feed-status-watchlist-ui.js
node feed-refresh-hardening.js
node bulk-inventory-hardening.js
node <<'NODE'
const s=require('node:fs').readFileSync('server.js','utf8');
const names=['dedupeAdvisoryRecords','legacyResultTrackingKey','resultTrackingKey','norm','assess','isActionableVerdict','verCmp','logAutomaticRemediationChange','appendRemediationAudit','queueAutomaticAffectedEmail','priorityFor','exploitationSignal','processImpactEmailOutbox','saveDb','getImpactNotificationSettings','queueImpactEmailForUser'];
for(const n of names){
 const re=new RegExp('(?:async\\s+)?function\\s+'+n+'\\s*\\(');const m=re.exec(s);
 if(m){let q=s.indexOf('\nfunction ',m.index+1);if(q<0)q=s.length;console.log('DEPENDENCY_SOURCE_'+n+'_BEGIN');console.log(s.slice(m.index,q));console.log('DEPENDENCY_SOURCE_'+n+'_END');}
 else {const rx=new RegExp('(?:const|let|var)\\s+'+n+'\\s*=');const v=rx.exec(s);console.log('DEPENDENCY_SOURCE_'+n+'_DECLARATION_'+(v?'FOUND':'NOT_FOUND'));if(v){const line=s.slice(v.index,s.indexOf('\n',v.index));console.log(line)}}
}
NODE
node threavise-premium-ui.js
node threavise-dashboard-welcome.js
node reports-module.js
rm -f .patch-version-verification.js
npm install --omit=dev
node --check server.js
npm test
