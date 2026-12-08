# Threavise React frontend

The production frontend is a single React application served at the site root (`/`). The backend remains the existing Node.js API server.

## Requirements

- Node.js 18 or later
- The Threavise Node.js backend
- The configured PostgreSQL database, accessed only by the backend through `DATABASE_URL`

## Local development

Start the backend on port 3000, then run the Vite development server:

```bash
npm install --prefix frontend
npm run dev --prefix frontend
```

Vite proxies `/api` and `/auth` requests to the backend.

## Production build

From the repository root:

```bash
npm run build
npm start
```

The root build runs the Vite production build and writes the React application to generated `public/`. The Node.js server serves that build at `/`. The `/react/` path remains a compatibility alias to the same React application; there is no separate legacy frontend.

The React application uses the existing backend APIs and database. Frontend cleanup does not reset, migrate, or delete application data. Keep database credentials and persistent runtime files in the hosting provider's protected configuration and storage.
