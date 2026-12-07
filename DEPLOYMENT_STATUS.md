# Deployment preparation status

This repository contains deployment preparation files. Do not deploy this application for real company use until the hardening items below are completed.

## Runtime configuration

- Node.js 18 or later
- `npm install`
- `npm start`
- Set `DATABASE_URL` to the direct connection string for the Prisma Postgres database. Do not use a Neon connection string. Keep the credential only in the hosting provider's encrypted secret settings.
- The server must bind to `0.0.0.0` and use the hosting provider's `PORT` variable.
- Set `DATA_DIR` to a mounted persistent storage directory.

## Required before public use

1. Add protected first-administrator bootstrap so an unauthenticated visitor cannot claim the first admin account.
2. Replace or harden in-memory sessions for restartable or multi-instance hosting; use secure cookie settings and persistent session storage.
3. Configure persistent storage, backups, restore testing, and safe concurrent writes. Do not use an ephemeral filesystem for the JSON database.
4. Configure HTTPS, trusted-proxy handling, rate limiting, secure headers, request limits and administrator access restrictions.
5. Ensure scheduled feed jobs run only once when multiple app instances are used.
6. Perform end-to-end tests for authentication, RBAC, NVD, EPSS, CERT-In, feed scheduling, and alert workflows on the deployed host.

Do not commit `data/`, `.env`, passwords, API keys or user records. This note is not a production security certification.

## Node.js app-hosting build

- The root `package.json` exposes `npm run build` and runs `bash build.sh` so app-hosting platforms can build the React assets before starting the Node.js server.
- The build creates `public/react/index.html` and its assets; `npm start` then serves the React application at `/`.
- If the React build output is missing, `/` falls back to the legacy interface instead of returning `Not found`.

## Frontend routes

- `/` serves the React application by default.
- `/react/` remains an alias for the React application.
- `/legacy/` serves the previous interface as a rollback path.

The root-route switch changes frontend routing only. It does not reset, migrate, or alter database records.
