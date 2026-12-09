# Deployment preparation status

This document tracks deployment prerequisites. A successful source build and passing CI are necessary checks, not a production security certification.

## Runtime configuration

- Node.js 20.19.0 or later (matches `package.json` `engines.node`)
- Run `npm run build` before `npm start`
- Set `DATABASE_URL` to the existing Prisma Postgres connection string. Keep the credential only in the hosting provider's encrypted secret settings.
- Bind the server to `0.0.0.0` and use the hosting provider's `PORT` variable.
- Set `DATA_DIR` to the existing mounted persistent storage directory.
- Preserve the existing `app-secret.key` so encrypted SMTP and Google SSO settings remain decryptable.

## Required before public use

1. Add protected first-administrator bootstrap so an unauthenticated visitor cannot claim the first admin account.
2. Replace or harden in-memory sessions for restartable or multi-instance hosting; use secure cookie settings and persistent session storage.
3. Configure persistent storage, backups, restore testing and safe concurrent writes. Do not use an ephemeral filesystem for runtime JSON state or the application secret.
4. Configure HTTPS, trusted-proxy handling, rate limiting, secure headers, request limits and administrator access restrictions.
5. Ensure scheduled feed jobs run only once when multiple app instances are used.
6. Perform end-to-end tests for authentication, RBAC, NVD, EPSS, CERT-In, feed scheduling and alert workflows on the deployed host.

Do not commit `data/`, `.env`, passwords, API keys or user records.

## Node.js app-hosting build

- The root `package.json` exposes `npm run build`, which runs `build.sh`.
- The build creates the complete React application at `public/index.html` and bundles its static assets under `public/assets/`.
- The Node.js server serves that compiled React application at `/`. The build is required; the server no longer falls back to source HTML or a second frontend.
- `/react/` remains a compatibility alias to the same React application.
- `/legacy/` redirects to `/`; there is no separate legacy frontend.

## Database and data preservation

The application uses the existing Prisma Postgres database through `DATABASE_URL`. This frontend cleanup does not change the PostgreSQL schema, migration marker, database connection, `DATA_DIR`, user records, inventory, advisories, impact results or audit history. Do not reset the database or replace persistent storage during deployment.

After merging a code change, redeploy the latest `main` branch with the build command enabled. Confirm the deployed Git commit SHA before validating the UI.
