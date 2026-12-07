#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
echo "Building Threavise from tracked application source..."
echo "Build mode: modular source tree"
echo "Source of truth: src/"
echo "Server module restoration validation"
echo "Dependency lockfile validation"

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
  "src/services/reporting.js"
  "src/services/team-access.js"
  "src/storage/postgres-state-store.js"
  "src/public/index.html"
  "frontend/package.json"
  "frontend/index.html"
  "frontend/vite.config.js"
  "frontend/src/main.jsx"
  "frontend/src/App.jsx"
  "frontend/src/ModulePages.jsx"
  "frontend/src/api.js"
  "frontend/src/styles.css"
  "src/public/css/app.css"
)

for file in "${required_files[@]}"; do
  if [[ ! -f "$file" ]]; then
    echo "Missing application source file: $file"
    exit 1
  fi
done

if [[ ! -d src/public/js ]] || ! find src/public/js -maxdepth 1 -type f -name '*.js' -print -quit | grep -q .; then
  echo "Missing external frontend JavaScript assets under src/public/js."
  exit 1
fi

mkdir -p public
cp -a src/public/. public/

npm ci --omit=dev --no-audit --no-fund

# Build the new React frontend into the generated public directory.
npm install --prefix frontend --include=dev --no-audit --no-fund
npm run build --prefix frontend

node --check server.js
node --check src/server.js
while IFS= read -r -d '' asset; do
  node --check "$asset"
done < <(find src -type f -name '*.js' -print0 | sort -z)

TREAVISE_SCAN_TEST_MODE=1 npm test
