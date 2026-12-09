# Threavise | Security Intelligence

Threavise is a private Node.js and React application for security-advisory monitoring, product inventory impact assessment, remediation tracking and reporting.

## Application structure

The repository has one supported browser frontend: React.

- `frontend/src/App.jsx` — React application shell, sign-in, session lifecycle, navigation and dashboard.
- `frontend/src/ModulePages.jsx` — Product Management, Threat Intelligence, Impact Results, Remediation, Reports and Administration screens.
- `frontend/src/api.js` — authenticated API transport and response handling.
- `frontend/src/styles.css` — shared React design system and responsive styling.
- `frontend/public/` — static assets copied into the production build.
- `src/server.js` — Node.js HTTP server, application startup and route orchestration.
- `src/auth/` — password, cookie and user-serialization helpers.
- `src/domain/` — shared domain rules, including version comparison and affected-version assessment.
- `src/http/` — HTTP response, request, CSV and static-directory helpers.
- `src/integrations/` — advisory and vulnerability-feed parsers.
- `src/routes/` — API handlers for authentication, feeds, reports, advisories, inventory, remediation and notifications.
- `src/services/` — feed ingestion and scheduling, team access, prioritization, impact scanning, background workers and reporting.
- `src/storage/` — PostgreSQL persistence and relational workspace storage.
- `tests/` — backend, API, persistence, React architecture and regression tests.

The root `server.js` is the stable process entry point. The frontend source is built by Vite into the generated `public/` directory; generated files are not committed. The old HTML/JavaScript frontend has been removed. The server serves the React build at `/`; `/react/` remains a compatibility alias.

## Build and test locally

Requirements: Node.js 20.19.0 or later, npm and Bash.

```bash
bash -n build.sh
bash build.sh
npm test
npm start
```

The build validates the required source tree, installs the server runtime dependencies, builds the React frontend, checks backend JavaScript syntax and runs the regression suite. A production build is required before starting the server.

## Prisma Postgres

Threavise uses **Prisma Postgres as its managed PostgreSQL database provider**. The application connects using the `DATABASE_URL` environment variable and the existing `postgres` Node.js driver; this repository does not use Prisma ORM or Prisma Client.

Keep the direct Prisma Postgres connection string in the hosting provider's encrypted secrets. Never commit it. Do not change the configured database URL, persistent `DATA_DIR`, or `app-secret.key` as part of frontend maintenance.

The existing relational workspace migration creates indexed tables for users, teams, memberships, products, inventory components, advisories, impact results, audit events and report snapshots. The migration marker is `001-relational-workspace`. Existing record IDs, collection ordering and JSON payloads are preserved by that migration. Settings, sessions, password reset challenges and encrypted authentication configuration continue using their existing PostgreSQL state/session tables.

After the relational migration, those relational tables are the active persistence source for core collections. The original workspace JSONB documents remain migration references and are not a current rollback copy. Do not remove `DATABASE_URL`, drop tables, reset the database, or replace the persistent data directory as a frontend deployment shortcut. Back up the Prisma Postgres database and persistent disk before any future storage migration.

The server still maintains in-memory compatibility collections for existing feed, scan and business workflows. Relational persistence and page-level pagination reduce database write and query payloads, but not all background services have been converted to independent workers or fully lazy SQL reads. Until multi-writer concurrency is validated, run one application instance.

See [POSTGRESQL_MIGRATION.md](POSTGRESQL_MIGRATION.md) for the migration, verification and rollback checklist.

## Application capabilities

The React application includes the dashboard, Product Management with Product Inventory and bulk CSV import, Threat Intelligence source controls and feed refresh, paginated Impact Results, Critical Advisory Management, Remediation audit history and reminders, Reports, and Administration for users, teams and Super Admin configuration. Dashboard refresh uses the bounded `/api/dashboard-summary` endpoint rather than downloading the full workspace on each poll.

### Critical Advisory Management

Critical Advisory Management eligibility is determined by an explicit match to SaaS and/or On-premises Product Inventory; CVSS does not determine whether a matched case is included. The module uses its dedicated risk prioritization configuration to rank eligible cases, then refreshes existing cases with new EPSS, CISA KEV, exploitability and Product Inventory data. Newly high-exploitability cases move to the full response path. Matching components are linked to products, teams and SPOCs. The module evaluates exploitability signals (CISA KEV, EPSS >= 10%, vendor-confirmed exploitation, or public exploit) and tracks the Critical Clock milestones. The overnight 08:00 start uses `CRITICAL_ADVISORY_TIME_ZONE`; the default is `Asia/Kolkata`. Set this environment variable to the organisation's agreed time zone if different. The module stores its cases in the existing workspace state and PostgreSQL persistence.

The module follows the playbook's scenario paths: high-exploitability response, low-exploitability P2-style response with a 14-day fix target and Monday KEV review, bundled On-premise patch readiness, and customer-managed component compatibility validation. Engineering can record an ETA and escalate to the assigned Engineering SPOC head by email. Critical advisory inventory matching uses exact component names and explicitly maintained aliases. Overdue milestones queue a single reminder at the milestone due time to the assigned owner(s); an overdue Engineering assessment also queues an escalation to the assigned Engineering SPOC head. Automatic delivery uses the Admin-controlled Impact email notifications setting and existing email outbox. Manual reminders remain available in Notifications & Reminders; no recurring reminder interval is assumed.

Public advisory drafts use the `42G-YYYY-NNN` identifier and the playbook's six public statuses. Administrators can seed the annual sequence from the last ID already used on the existing public advisory page to avoid collisions. Product Owner approval is required before Marketing approval and publication. Published, customer-safe advisory records are available through the unauthenticated read-only endpoint `GET /api/public/critical-advisories` and individual records through `GET /api/public/critical-advisories/:advisoryId`. Only approved public fields are exposed; internal investigation notes are not returned.

The On-premises customer communication playbook contains three separate customer email drafts: initial security advisory notification, fix / patch availability notification, and final resolution notification. Each step has independent draft, manual-send, sender, date and evidence tracking; Step 2 requires Step 1 completion and a tested fix, and Step 3 requires Step 2 completion, a resolved On-premises track and validation evidence. Threavise prepares and copies drafts but does not send customer emails automatically. Bundled versus customer-managed components must be classified before customer email drafting. The module also tracks the six required source subscriptions (CISA, CERT-In, component vendors, OS vendors, cloud providers and code dependencies) and their owners. Jira and Google Chat integrations are intentionally excluded.

## Change guidelines

1. Keep browser changes in `frontend/src/` and static browser assets in `frontend/public/`.
2. Keep backend changes in the appropriate `src/auth/`, `src/domain/`, `src/http/`, `src/integrations/`, `src/routes/`, `src/services/` or `src/storage/` module.
3. Keep `src/server.js` focused on startup, dependency wiring and route orchestration; put reusable behavior in the relevant module.
4. Add regression tests for behavior changes and module boundaries.
5. Keep `package.json` as the canonical server manifest and retain its lockfile. The frontend has its own manifest under `frontend/`.
6. Keep secrets, credentials, local user data, `.env` files, `node_modules/` and runtime `data/` out of Git.

## CI and deployment

GitHub Actions validates builds and regression tests for pull requests targeting `main`. The hosting build must run `npm run build` before `npm start`. Passing CI does not by itself certify the application as production-ready; see [DEPLOYMENT_STATUS.md](DEPLOYMENT_STATUS.md).
