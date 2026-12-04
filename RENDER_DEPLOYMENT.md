# Deploy on Render

1. Sign in at https://dashboard.render.com/.
2. Choose **New → Blueprint**.
3. Connect GitHub and select the private repository `Santhusy/threat-advisory-management`.
4. Select branch `main` and confirm the Blueprint file `render.yaml`.
5. Render will prompt for `INITIAL_ADMIN_SETUP_TOKEN`. Enter a long, random one-time value and store it securely. Do not commit it to GitHub.
6. Review the paid web-service plan and the persistent disk configuration before applying. The disk is mounted at `/var/data`; the application writes its JSON files there using `DATA_DIR`.
7. Apply the Blueprint and wait for the build and deploy to complete.
8. Open the service's `onrender.com` URL. On first launch, enter the one-time setup token, then create the administrator account with a strong password.
9. After the administrator is created, remove `INITIAL_ADMIN_SETUP_TOKEN` from the service environment and redeploy. The setup endpoint remains closed because the administrator account already exists.

## Important limitations

- Keep one running service instance. The attached disk is single-instance storage and the application uses local JSON files.
- Sessions are held in memory and will be cleared when the service restarts or redeploys; users may need to sign in again.
- Render persistent disks preserve files only under the configured mount path. The app's `DATA_DIR` must remain `/var/data`.
- Do not upload your local `data/` folder, credentials, API keys, or company vulnerability/inventory records to the Git repository.
- This deployment is a controlled hosted pilot, not a completed production security certification. For broader multi-user production use, plan migration from JSON files to managed PostgreSQL, persistent sessions, tested backups/restore, centralized monitoring, and an organization-approved access control layer.
- If you need to migrate existing local records, do so separately and securely after deployment; never commit them to GitHub.
