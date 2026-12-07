# Neon PostgreSQL migration and validation

## Current migration

The relational migration is performed automatically by `src/storage/relational-workspace-store.js` when the new application starts with `DATABASE_URL` configured.

The migration:
- creates `threavise_users`, `threavise_teams`, `threavise_user_teams`, `threavise_products`, `threavise_inventory_components`, `threavise_advisories`, `threavise_impact_results`, `threavise_audit_events`, `threavise_report_snapshots` and `threavise_workspace_meta`;
- creates indexes for team membership, product ownership, component names, CVE, severity, CVSS, EPSS, remediation status, assignee and audit history;
- copies existing JSONB workspace records to normalized tables in the same transaction as migration marker `001-relational-workspace`;
- preserves record IDs, collection order and each full record payload;
- loads the normalized rows as the active source for the existing application services;
- retains the original `threavise_app_state` workspace/users/teams documents as an unchanged pre-migration reference.

The relational tables are now the primary persistence target for core workspace collections. Settings, sessions, password reset challenges and encrypted authentication settings continue to use their existing dedicated PostgreSQL records.

## Before deployment

1. Confirm the AIC environment variable is named exactly `DATABASE_URL` and its value is the Neon pooled connection string. Keep the value in hosting secrets; do not add it to Git.
2. Confirm `DATA_DIR` points to the persistent disk location that contains the current JSON state files and `app-secret.key`.
3. Take a Neon backup and a separate hosting persistent-disk backup before the first relational deployment.
4. Keep the same `app-secret.key`; it is required to decrypt the saved SMTP and Google SSO settings.
5. Use one application instance until concurrent relational writers and background workers have been validated.

## First startup behaviour

The application first reads the current legacy PostgreSQL documents, then creates and populates the relational schema inside a transaction. If the transaction fails, the schema migration marker is not committed and the original JSONB documents remain unchanged. On successful startup, the relational collections are loaded and become the active in-memory compatibility view.

The one-time migration marker is:
`001-relational-workspace`

The following core collections are migrated:
- users and teams, including the user/team membership join table;
- products and Product Inventory components, including on-premises inventory;
- advisories and impact results;
- audit events and report snapshots;
- additional workspace settings/metadata not represented by those collections.

The original JSONB workspace documents are not refreshed by later relational writes. They are kept for migration traceability and must not be treated as a live rollback copy.

## Verify the migration

After the first successful deployed startup, run in Neon SQL Editor:

```sql
SELECT migration_key, applied_at, source_counts
FROM threavise_schema_migrations
ORDER BY applied_at;

SELECT 'users' AS table_name, COUNT(*) AS records FROM threavise_users
UNION ALL SELECT 'teams', COUNT(*) FROM threavise_teams
UNION ALL SELECT 'products', COUNT(*) FROM threavise_products
UNION ALL SELECT 'inventory', COUNT(*) FROM threavise_inventory_components
UNION ALL SELECT 'advisories', COUNT(*) FROM threavise_advisories
UNION ALL SELECT 'impact_results', COUNT(*) FROM threavise_impact_results
UNION ALL SELECT 'audit_events', COUNT(*) FROM threavise_audit_events
UNION ALL SELECT 'report_snapshots', COUNT(*) FROM threavise_report_snapshots
ORDER BY table_name;
```

Compare the counts to the migration's `source_counts`. For the current source workspace, the previously verified starting counts were:
- Products: 1
- Inventory components: 1
- Advisories: 2,342
- Impact results: 2,342
- Audit events: 6
- Teams: 1
- Users: 2

Those are a pre-deployment baseline, not a claim that the migration has already run on the live Neon database.

Then validate sign-in, Product Management, Product Inventory, Impact Results, team scoping, one test inventory update, impact-job completion, remediation updates and reports. Restart the service and confirm the same data remains visible.

## Rollback precautions

Do not remove `DATABASE_URL` after relational writes have started. The retained legacy `threavise_app_state` JSONB documents are pre-migration references and will be stale after the first relational changes. Rollback requires a planned export/restore from the relational tables or a tested Neon backup restore. Do not drop the new tables as a rollback shortcut.

## Current performance boundary

The migration removes the single large JSONB workspace as the active persistence document and prevents whole-workspace JSONB rewrites for core collection changes. Product Management, Product Inventory and Impact Results now have indexed relational query paths. Inventory and Impact Results use server-side filtering and pagination; the browser renders only the requested page.

The legacy dashboard, scanner and feed-processing services still use in-memory compatibility arrays and the initial dashboard bootstrap still returns a broad data set. They are not yet fully converted to lazy SQL reads or an independent worker process. Relational persistence and page-level pagination reduce database writes and page-query payloads, but they do not guarantee that every cold start will be instant. A free hosting service can also sleep independently of Neon.

After deployment, use **Super Admin → Configurations → Database & Storage Health**. The check now reports the running storage mode and whether the relational migration was loaded. In Neon SQL Editor, `threavise_schema_migrations` should contain `001-relational-workspace`; if the table is absent, the application version containing the migration has not yet completed startup against that database.
