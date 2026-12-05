#!/usr/bin/env bash
set -euo pipefail
ARCHIVE="application-source.zip"
if [[ ! -f "$ARCHIVE" && -f "application-source.zip.zip" ]]; then
  ARCHIVE="application-source.zip.zip"
fi
if [[ ! -f "$ARCHIVE" ]]; then
  echo "Missing application-source.zip. Add the application source ZIP to the repository root."
  exit 1
fi
PACKAGE_MANIFEST="$(mktemp)"
cleanup() {
  rm -rf .app-unpack
  rm -f "$PACKAGE_MANIFEST" .patch-version-verification.js
}
trap cleanup EXIT
cp package.json "$PACKAGE_MANIFEST"
rm -rf .app-unpack
mkdir .app-unpack
unzip -q "$ARCHIVE" -d .app-unpack
if [[ ! -f .app-unpack/work479/server.js || ! -f .app-unpack/work479/public/index.html ]]; then
  echo "The source ZIP does not contain the expected work479 application files."
  exit 1
fi
cp -a .app-unpack/work479/. .
cp "$PACKAGE_MANIFEST" package.json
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
node feed-refresh-hardening.js
node bulk-inventory-hardening.js
node impact-scan-async-hardening.js
node coordinated-refresh-scan.js
node threavise-premium-ui.js
node threavise-dashboard-welcome.js
node reports-module.js
# Keep the checked-in manifest authoritative over legacy bundled metadata writes.
cp "$PACKAGE_MANIFEST" package.json
rm -f .patch-version-verification.js
npm install --omit=dev --no-audit --no-fund
node --check server.js
TREAVISE_SCAN_TEST_MODE=1 npm test
