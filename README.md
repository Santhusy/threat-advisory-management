# Threavise | Security Intelligence

Threavise is a private Node.js application for security-advisory monitoring, product inventory impact assessment, remediation tracking and reporting.

## Repository layout

- `application-source.zip.zip` contains the baseline application source. The build expects the files under `work479/` in that archive.
- Root-level JavaScript files are ordered build-time transformations. They update the extracted application and add regression coverage.
- `build.sh` is the authoritative build sequence. Keep its order intentional; some transformations update the source generator used by later steps.
- `package.json` is the canonical application version and direct runtime dependency manifest.
- `tests/` contains Node.js regression tests. Tests run against the generated application after the build.

The generated `server.js`, generated application files and local `data/` directory are build/runtime outputs, not substitutes for the baseline archive and its transformation scripts.

## Build and test locally

Requirements: Node.js 18 or later, npm, Bash, `unzip` and `gzip`.

```bash
bash -n build.sh
bash build.sh
npm test
npm run check:build-pipeline
npm start
```

Run the build before the tests: it extracts the baseline source, applies the transformations, installs the runtime dependencies and executes the regression suite. The application listens on the port configured by the runtime environment.

## Change guidelines

1. Make application changes in the baseline source or an explicit transformation step; do not rely on editing generated files that are recreated by the next build.
2. Keep transformations idempotent where possible. Use a clear marker for inserted sections and fail with a useful error if an expected source anchor is missing.
3. Add or update a regression test for each behaviour change.
4. Do not change the application version from an individual transformation. Update the version and direct dependencies in `package.json`.
5. Do not run the same transformation twice in succession. If a second pass is genuinely required, document why and cover it with a test.
6. Keep secrets, credentials, local user data, `.env` files and runtime `data/` out of Git.

## CI

GitHub Actions runs the build and regression tests for branch pushes and pull requests targeting `main`. A pull request should have a successful build check before it is considered for merge.

## Deployment status

Deployment and production hardening are tracked separately. Passing the repository build and tests does not certify the application as production-ready. See [DEPLOYMENT_STATUS.md](DEPLOYMENT_STATUS.md) for the current deployment prerequisites.
