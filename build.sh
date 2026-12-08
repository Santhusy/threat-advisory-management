#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

echo "Building Threavise React application and Node.js API..."
echo "Backend source: src/"
echo "Frontend source: frontend/src/"

required_files=(
  "server.js"
  "package-lock.json"
  "src/server.js"
  "src/domain/versioning.js"
  "src/http/csv.js"
  "src/http/http-utils.js"
  "src/http/public-directory.js"
  "src/auth/passwords.js"
  "src/auth/user-serializer.js"
  "src/integrations/advisory-parsers.js"
  "src/routes/authentication.js"
  "src/routes/reports.js"
  "src/routes/advisory.js"
  "src/routes/inventory.js"
  "src/routes/remediation.js"
  "src/routes/feeds.js"
  "src/services/advisory-rules.js"
  "src/services/feed-ingestion.js"
  "src/services/feed-refresh-scheduler.js"
  "src/services/impact-scanner.js"
  "src/services/impact-scan-scheduler.js"
  "src/services/inventory-impact-worker.js"
  "src/services/reporting.js"
  "src/services/team-access.js"
  "src/storage/postgres-state-store.js"
  "src/storage/relational-workspace-store.js"
  "frontend/package.json"
  "frontend/index.html"
  "frontend/vite.config.js"
  "frontend/src/main.jsx"
  "frontend/src/App.jsx"
  "frontend/src/ModulePages.jsx"
  "frontend/src/api.js"
  "frontend/src/styles.css"
  "frontend/public/threavise-logo.webp"
)

for file in "${required_files[@]}"; do
  if [[ ! -f "$file" ]]; then
    echo "Missing application source file: $file"
    exit 1
  fi
done

# Remove stale generated assets before producing the current React build.
rm -rf public
mkdir -p public

# Install only the server's runtime dependencies in the root package.
npm ci --omit=dev --no-audit --no-fund

# Build the React UI to public/ so the Node server has one static frontend.
npm install --prefix frontend --include=dev --include=optional --no-audit --no-fund

# npm can omit Rollup's platform-specific optional package in clean CI installs.
# Install the exact native package matching the resolved Rollup version.
ROLLUP_VERSION="$(node -p "require('./frontend/node_modules/rollup/package.json').version")"
npm install --prefix frontend --no-save --no-audit --no-fund "@rollup/rollup-linux-x64-gnu@${ROLLUP_VERSION}"

npm run build --prefix frontend

test -f public/index.html
test -f public/threavise-logo.webp

node --check server.js
node --check src/server.js
while IFS= read -r -d '' asset; do
  node --check "$asset"
done < <(find src -type f -name '*.js' -print0 | sort -z)

TREAVISE_SCAN_TEST_MODE=1 npm test
