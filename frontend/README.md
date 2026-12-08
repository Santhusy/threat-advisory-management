# Threavise React frontend

This is the only supported Threavise browser frontend. The Node.js server serves the production build at `/`; `/react/` remains a compatibility alias to the same React application.

## Requirements

- Node.js 18 or later
- The Threavise Node.js API server
- The configured Prisma Postgres database through the server's `DATABASE_URL`

## Local development

From the repository root:

```bash
npm install --prefix frontend
npm run dev --prefix frontend
```

Vite proxies `/api` and `/auth` requests to `http://localhost:3000`. Start the backend on port 3000 first.

## Production build

```bash
npm install --prefix frontend
npm run build --prefix frontend
```

The build writes the complete React application and static assets to the root `public/` directory. Run the repository build script for the full server build and regression validation:

```bash
bash build.sh
```

## Application modules

The React application includes sign-in and Google Workspace SSO, protected navigation, dashboard, Product Management and Product Inventory, Threat Intelligence and feed controls, Impact Results, Remediation notifications and audit history, Reports, and Administration for users, teams and Super Admin settings.

The dashboard calls the bounded `/api/dashboard-summary` endpoint and refreshes at most once per minute while visible. Inventory and Impact Results use their dedicated paginated APIs. The application uses the existing Node.js APIs and Prisma Postgres database; this frontend cleanup does not reset, migrate or modify database records.
