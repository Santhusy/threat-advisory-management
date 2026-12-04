# Deploy on Render

1. Sign in at https://dashboard.render.com/.
2. Choose **New → Blueprint**.
3. Connect GitHub and select the private repository `Santhusy/threat-advisory-management`.
4. Select branch `main` and confirm the Blueprint file `render.yaml`.
5. Render will prompt for `INITIAL_ADMIN_SETUP_TOKEN`. Enter a long, random one-time value and store it securely. Do not commit it to GitHub.
6. Review the paid web-service plan and the persistent disk configuration before applying. The disk is mounted at `/var/data`; the application writes its JSON files there using `DATA_DIR`.
7. Apply the Blueprint and wait for the build and deploy to complete.
8. Open the service's `onrender.com` URL. On first launch, enter the one-time setup token, then create the administrator account with a strong password.
9. For this Free-tier test deployment, keep `INITIAL_ADMIN_SETUP_TOKEN` configured in the Render environment. The Free filesystem can be erased when the service sleeps, restarts, or redeploys; if that happens, the user database may disappear and you may need the token to create the administrator again. Protect the token like a password and do not put it in GitHub.

## Important limitations

- The Free plan has no persistent disk. The application uses local JSON files, so user accounts, settings, inventory and advisories can be lost when the service spins down, restarts or redeploys. Use only test data.
- Sessions are held in memory and will be cleared when the service restarts or redeploys; users may need to sign in again.
- `DATA_DIR=./data` is ephemeral on the Free plan. Do not rely on it to preserve any records.
- Do not upload your local `data/` folder, credentials, API keys, or company vulnerability/inventory records to the Git repository.
- Free web services sleep after 15 minutes without inbound traffic and take about a minute to wake. The app's interval-based threat-feed and EPSS scheduler will not run reliably while the instance is asleep. This is a demonstration only, not an operational monitoring service.
- This deployment is a controlled hosted test, not a production security certification. For broader multi-user production use, plan migration from JSON files to managed PostgreSQL, persistent sessions, tested backups/restore, centralized monitoring, and an organization-approved access control layer.
- If you need to migrate existing local records, do so separately and securely after deployment; never commit them to GitHub.
