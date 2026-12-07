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

The React foundation, sign-in flow, protected shell, dashboard summary and module navigation are implemented first. The existing workspace remains available for modules that have not yet completed migration. This is intentional: the new UI is not made the default until module-by-module parity and regression testing are complete.

The React dashboard calls the lightweight \`/api/dashboard-summary\` endpoint rather than downloading the full workspace. It refreshes at most once per minute while visible and prevents overlapping requests.

The application continues to use the existing backend APIs and the existing Prisma Postgres database. No database reset or data migration is performed by this frontend.
