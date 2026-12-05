#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
echo "Building Threavise from tracked application source..."
echo "Build mode: modular source tree"
echo "Source of truth: src/"
echo "Modular source validation run"
echo "Current source fixture scope validation"
echo "Verify top-level fixture imports"

required_files=(
  "server.js"
  "src/server.js"
  "src/domain/versioning.js"
  "src/http/csv.js"
  "src/http/http-utils.js"
  "src/auth/passwords.js"
  "src/auth/user-serializer.js"
  "src/integrations/advisory-parsers.js"
  "src/public/index.html"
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

npm install --omit=dev --no-audit --no-fund

node --check server.js
node --check src/server.js
while IFS= read -r -d '' asset; do
  node --check "$asset"
done < <(find src/public/js -maxdepth 1 -type f -name '*.js' -print0 | sort -z)

TREAVISE_SCAN_TEST_MODE=1 npm test
