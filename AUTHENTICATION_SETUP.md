# Hybrid authentication setup

The application supports local username/password login, optional Google Workspace OIDC SSO, and email OTP password recovery.

## Roles
- First account on a new installation: Super Admin.
- Existing installation with no Super Admin: earliest existing Admin is promoted at startup.
- Super Admin can create/manage multiple Admins, Super Admins, Analysts and Viewers.
- Admin can manage Analyst and Viewer accounts, but cannot create, promote, modify or delete Admin/Super Admin accounts.
- At least one active Super Admin must remain.

## Google Workspace SSO
Create an OAuth 2.0 Web application client and register `https://YOUR_HOST/auth/google/callback` as an authorized redirect URI. Configure these environment variables on the server: `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI`, and `GOOGLE_ALLOWED_DOMAINS` (comma-separated Workspace domains). Provision the user in the application first with the same verified email; SSO does not auto-create accounts.

## SMTP and password-reset OTP
Configure `SMTP_HOST`, `SMTP_PORT` (587 for STARTTLS or 465 for implicit TLS), `SMTP_SECURE`, optional `SMTP_USER` and `SMTP_PASS`, and `SMTP_FROM`. Google Workspace SMTP relay must be approved and configured by the Workspace administrator. The forgot-password OTP is six digits, single-use, valid for 10 minutes, limited to five verification attempts and throttled to one send per minute per email address.

## Persistent sessions
Sessions are saved as SHA-256 token hashes in `DATA_DIR/sessions.json`. The default lifetime is 14 days and `SESSION_TTL_DAYS` can be configured from 1 to 90. Keep `DATA_DIR` on persistent storage and back it up. A password reset revokes that user's existing sessions.

Never commit OAuth client secrets, SMTP credentials or setup tokens to GitHub. Configure them as protected environment variables on the hosting platform. Use HTTPS for hosted deployments.