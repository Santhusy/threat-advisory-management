# Threavise React frontend

This is the new React frontend, served at \`/react/\` after the production build. The existing frontend remains available at \`/\` during the phased migration.

## Requirements

- Node.js 18 or later
- The existing Threavise Node.js API server
- The configured Prisma Postgres database (through the server's \`DATABASE_URL\`)

## Local development

From the repository root:

\`\`\`bash
npm install --prefix frontend
npm run dev --prefix frontend
\`\`\`

Vite proxies \`/api\` and \`/auth\` requests to \`http://localhost:3000\`. Start the existing backend on port 3000 first.

## Production build

\`\`\`bash
npm install --prefix frontend
npm run build --prefix frontend
\`\`\`

The build writes static assets to \`public/react/\`. The Node.js server serves the built React application at \`/react/\`.

## Migration status

The React frontend includes the sign-in and SSO flow, protected shell, dashboard, Product Management, paginated Product Inventory and bulk CSV upload, Threat Intelligence source controls and refresh, paginated Impact Results, Remediation notifications and audit history, Reports, and Administration for users, teams and Super Admin authentication settings. The React frontend is the default application at `/`. The previous interface remains available at `/legacy/` as a rollback path.

The React dashboard calls the lightweight \`/api/dashboard-summary\` endpoint rather than downloading the full workspace. It refreshes at most once per minute while visible and prevents overlapping requests.

The application continues to use the existing backend APIs and Prisma Postgres as the only database. Configure `DATABASE_URL` with the direct Prisma Postgres connection string in the hosting provider's secret settings. Do not leave a Neon URL configured. No database reset or data migration is performed by this frontend.
