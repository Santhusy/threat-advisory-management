# Threavise | Security Intelligence

Threavise is a private Node.js application for security-advisory monitoring, product inventory impact assessment, remediation tracking and reporting.

## Source layout

The application source of truth is now tracked under `src/`:

- `src/server.js` — HTTP server startup and application route orchestration.
- `src/auth/` — password verification helpers and safe user serialization.
- `src/domain/` — core domain rules, including version comparison and affected-version assessment.
- `src/http/` — request/response helpers and CSV import/export handling.
- `src/integrations/` — advisory and vulnerability-feed parsers.
- `src/routes/` — API handlers for authentication, feeds/source configuration, reports, advisories, inventory, remediation notifications and audit events.
- `src/services/` — isolated feed ingestion and refresh scheduling, team access, advisory prioritization, impact scanning and scheduling, and reporting services. Services receive application state through injected dependencies.
- `src/public/index.html` — page markup and navigation structure.
- `src/public/css/app.css` — application styles.
- `src/public/js/` — ordered browser scripts for the existing workspace.
- `frontend/` — the phased React frontend, built to `public/react/` and served at `/react/`.

The root `server.js` is a small compatibility entry point. The build copies tracked frontend assets into `public/` for the server's static-file handler. If a hosting provider skips the build step, the server falls back to serving the tracked assets directly from `src/public/`.

## Build and test locally

Requirements: Node.js 18 or later, npm and Bash.

```bash
bash -n build.sh
bash build.sh
npm test
npm start
```

The build copies from `src/`, validates the server and browser JavaScript, installs runtime dependencies and runs the regression suite. It no longer extracts the embedded application ZIP or runs the historical patch chain.

## Prisma Postgres storage

Set `DATABASE_URL` in the hosting provider's secret/environment settings to the direct PostgreSQL connection string issued by Prisma Postgres. Keep the value in hosting secrets; never commit it. Remove or replace any previous Neon connection string. Prisma Postgres is the only supported database provider for this deployment.

The relational workspace migration runs automatically on the first startup of a version containing `src/storage/relational-workspace-store.js`. It creates indexed tables for users, teams, user/team memberships, products, inventory components, advisories, impact results, audit events and report snapshots. The first migration copies the existing records from the legacy PostgreSQL JSONB workspace inside one transaction and records migration `001-relational-workspace`. Record IDs, order and full per-record JSONB payloads are retained; frequently filtered values are also stored in typed columns.

After migration, the relational tables are the primary persistence source for those collections. Product, inventory, advisory, result, audit and report changes are written as rows. Settings, sessions, reset challenges and encrypted authentication configuration remain in their dedicated existing PostgreSQL state/session tables. The original `threavise_app_state` workspace/users/teams documents are intentionally retained as a pre-migration reference and are not updated by the new relational writer; do not use them as the live copy after migration.

A separate JSON file backup is still made under `DATA_DIR/pre-prisma-json-backup/` when available. Keep the same persistent `DATA_DIR` and `app-secret.key` so encrypted SMTP and Google SSO settings remain decryptable. Back up the Prisma Postgres database before first deployment of the migration.

The migration is transactional and repeatable: the migration marker prevents a second import, and later writes synchronise only collections whose content changed. The old JSONB workspace is retained for diagnosis, not automatic rollback. A rollback after new relational writes must export/restore from the relational tables; simply removing `DATABASE_URL` would expose stale JSON files.

The application still keeps a compatibility copy of the workspace in process memory because advisory scanning and some legacy business services use collection arrays. Normalized row storage removes whole-workspace JSONB rewrites, but it does not yet make every page a database-paginated query. Query-level pagination and a separately hosted worker remain further performance work. Until multi-writer concurrency is specifically validated, run one application instance.

See [POSTGRESQL_MIGRATION.md](POSTGRESQL_MIGRATION.md) for the migration, verification and rollback checklist.

## React frontend migration

The React frontend is the default application at `/` (also available at `/react/`). The previous workspace remains available at `/legacy/` as a rollback path. It now includes dashboard, Product Management, Product Inventory (including bulk CSV import), Threat Intelligence, paginated Impact Results, Remediation (including audit history and reminders), Reports, and Administration. The dashboard uses the bounded `/api/dashboard-summary` response rather than downloading the full workspace. The legacy UI at `/legacy/` remains available as the rollback path. No database reset or external data migration is performed by the frontend rebuild.

## Change guidelines

1. Make application changes in `src/`; do not edit generated files under `public/`.
2. Keep server modules focused. Place domain rules, authentication, HTTP helpers and integrations in their respective folders.
3. Keep browser scripts in `src/public/js/` and CSS in `src/public/css/`. Preserve the script order in `src/public/index.html` because the classic scripts share global application state.
4. Add regression tests for behaviour changes and module boundaries.
5. Keep `package.json` as the canonical version and dependency manifest. Use the committed lockfile for repeatable installs.
6. Keep secrets, credentials, local user data, `.env` files, `node_modules/` and runtime `data/` out of Git.

## CI

GitHub Actions validates the build and regression suite for branch pushes and pull requests targeting `main`. A pull request should pass CI before it is considered for merge.

## Deployment status

Deployment and production hardening remain separate work. Passing the repository build and tests does not certify the application as production-ready. See [DEPLOYMENT_STATUS.md](DEPLOYMENT_STATUS.md) for the current deployment prerequisites.
