# Neon PostgreSQL migration and validation

## What this change does

- Uses `DATABASE_URL` to connect to the Neon PostgreSQL database through the pooled URL.
- Creates the `threavise_app_state` table automatically.
- Imports the existing JSON state into PostgreSQL only when the matching database document is absent.
- Uses PostgreSQL as the active persistence target after initialization.
- Keeps a pre-migration copy of the JSON state files under `DATA_DIR/pre-neon-json-backup/`.
- Retains JSON-file storage when `DATABASE_URL` is not configured.
- Stops startup on a configured-but-unavailable database instead of silently using a second, divergent copy.

## Before the first PostgreSQL-backed deployment

1. Confirm the AIC environment variable is named exactly `DATABASE_URL` and its value is the Neon pooled connection string. Keep the value in AIC secrets; do not add it to Git.
2. Confirm `DATA_DIR` points to the persistent disk location that contains the current `workspace.json`, `users.json`, `teams.json`, and `settings.json`.
3. Keep `DATA_DIR` mounted and persistent between deployments. The local `app-secret.key` is required to decrypt SMTP and Google SSO settings, even after those encrypted settings are copied to PostgreSQL.
4. Back up the AIC persistent disk separately before the first migration. The automatic backup created by the app is an extra safeguard, not a replacement for the hosting backup.
5. Use one application instance for this compatibility phase. The current server still modifies shared in-memory objects and writes a whole workspace document; multiple live writers are not supported yet.

## First startup behaviour

The app copies any existing state JSON files and `app-secret.key` into `DATA_DIR/pre-neon-json-backup/` if a backup copy does not already exist. It then connects to Neon, creates the state table, and imports these document keys when absent. To prevent silently creating an empty workspace during a migration, first-time initialization requires either an existing `workspace` document in Neon or the local `workspace.json` file. Set `ALLOW_EMPTY_POSTGRES_INITIALIZATION=true` only when deliberately setting up a brand-new empty installation.

- `workspace` — advisories, inventory, impact results, logs, queues and audit data
- `users`
- `teams`
- `settings`
- `sessions`
- `password_reset_challenges`
- `auth_settings` — encrypted SMTP and Google SSO settings

For every key already present in PostgreSQL, the database copy is used. The app does not overwrite an existing database document with an older JSON file.

## Verify the database

In the Neon SQL Editor, run:

```sql
SELECT
  state_key,
  jsonb_typeof(payload) AS payload_type,
  pg_column_size(payload) AS payload_bytes,
  updated_at
FROM threavise_app_state
ORDER BY state_key;
```

Expect the document keys listed above after first initialization. Check the AIC application logs for:

```text
Threavise storage initialized: postgres ; imported documents: ...
```

The imported key list should include the documents imported from JSON on the first run. Subsequent restarts should normally show `none`.

Then validate the app in AIC: sign in, check team/user visibility, open Product Inventory and Impact Results, update one test component or finding, restart the app, and confirm the change remains. Also verify that configured SMTP/Google SSO settings remain readable; keep the same persistent `DATA_DIR` so `app-secret.key` is unchanged.

## Rollback precautions

Do not remove `DATABASE_URL` after users have started making changes in PostgreSQL. The JSON files are kept as the original pre-migration backup and will not contain newer PostgreSQL changes. Switching back to JSON after that point would show stale data. A rollback needs a planned export/restore from PostgreSQL or a tested backup restore.

## Current scope and limitations

This is Phase 1: a safe compatibility migration to PostgreSQL JSONB documents. It replaces core JSON files as the active write target, but the application still loads workspace documents into memory and still persists the workspace as a whole document. It is not yet a normalized relational schema and does not by itself solve high memory usage, large data reads, or event-loop pressure. Separate indexed tables, query-level pagination, and a separate background worker are later phases.

Check the Neon project's storage usage before importing large historical feed and result data. The free project's quota applies to the database, independently of the AIC persistent disk capacity.
