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
- `src/public/js/` — ordered browser scripts. The former application-core bundle is divided into bootstrap/authentication, dashboard rendering, product and inventory, threat intelligence, and advisory/remediation features.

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

## PostgreSQL / Neon storage

Set `DATABASE_URL` in the hosting provider's secret/environment settings to enable Neon PostgreSQL. Do not commit the connection string or put it in a tracked `.env` file. When `DATABASE_URL` is absent, the app continues to use its existing JSON-file storage.

On the first PostgreSQL-backed start, Threavise creates the `threavise_app_state` table and imports the existing `workspace.json`, `users.json`, `teams.json`, and `settings.json` state (plus sessions and encrypted authentication settings) only where that document does not already exist in PostgreSQL. Existing PostgreSQL documents take precedence on later starts. Before connecting, the app copies available JSON state files and `app-secret.key` into `DATA_DIR/pre-neon-json-backup/`. Keep `DATA_DIR` on persistent storage, especially because `app-secret.key` is required to decrypt the stored SMTP and Google SSO settings.

If `DATABASE_URL` is configured but PostgreSQL cannot be reached or the stored state is invalid, startup stops rather than silently switching back to JSON and creating two divergent copies. API mutations are acknowledged only after their queued PostgreSQL write is committed; background scan/feed writes are flushed periodically.

This is a compatibility-first storage migration: the existing application state is stored as JSONB documents in PostgreSQL and is still loaded into the running Node.js process. It connects Threavise to Neon and removes the core JSON files as the active write target, but it does **not yet** normalize advisories, inventory, results, and audit history into separate relational tables or eliminate the app's in-memory workspace. Query-level pagination and a separate background worker remain later performance work. Until that refactor is complete, run a single application instance to avoid concurrent whole-workspace writes.

See [POSTGRESQL_MIGRATION.md](POSTGRESQL_MIGRATION.md) for the migration and validation checklist.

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
