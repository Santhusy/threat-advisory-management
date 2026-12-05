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
base64 -d notifications-audit-sla.js.gz.b64 > .notifications-audit-sla.js.gz
gzip -dc .notifications-audit-sla.js.gz > .notifications-audit-sla.js
sed -i -e 's/^routes=/const routes=/' -e 's/^anchor=/const anchor=/' -e 's/^scan=/const scan=/' -e 's/^scanNew=/const scanNew=/' -e 's/"\\n".join(routes)/routes.join("\\n")/' -e '/^const scan=/d' -e '/^const scanNew=/d' -e '/^server=replaceOnce(server,scan,scanNew/d' .notifications-audit-sla.js
sed -i 's/,criticalAdvisory:false//' .notifications-audit-sla.js
sed -i "s/,criticalAdvisory:'Email for newly detected Critical advisories'//" .notifications-audit-sla.js
node -e 'const fs=require("fs"),p=".notifications-audit-sla.js";const s=fs.readFileSync(p,"utf8");fs.writeFileSync(p,s.replace(/runtime\.join\(\x27\\\\n\x27\)/,"runtime.join(\x27\\n\x27)"));'
node .notifications-audit-sla.js
rm -f .notifications-audit-sla.js .notifications-audit-sla.js.gz .patch-version-verification.js
npm install --omit=dev
node --check server.js
npm test
