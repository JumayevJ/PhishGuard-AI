# Implementation status

## Plan

1. Foundation: modular API, database migrations, authentication, application shell.
2. Working MVP: offline URL/email analysis, private history, database analytics.
3. Machine learning: documented dataset acquisition, grouped evaluation, trusted inference.
4. Advanced features: exports, API keys, administration, retention jobs.
5. Security and quality: adversarial tests, dependency checks, frontend workflows.
6. Delivery: containers, CI, deployment and research documentation, measured results.

## Progress

- Workspace and empty upstream repository inspected.
- Phases 1–2: API, SQLAlchemy schema and Alembic migration, authentication, offline scanners, private history, database analytics and responsive React workspace implemented.
- Phase 3: UCI PhiUSIIL acquired with CC BY 4.0 provenance. Three URL algorithms evaluated on 30,000 samples with disjoint domain groups. Held-out F1 0.993919; HTTPS ablation F1 0.988962. Calibration and global permutation importance recorded. Email training pipeline exists; no suitable licensed phishing-email corpus has been evaluated.
- Phase 4: JSON/CSV/PDF exports, scoped API keys, audited administration and retention worker implemented. Phishing.Database now supplies cached exact-URL reputation; other providers remain disabled. SMTP requires configuration.
- Phase 5: All 44 backend tests passed against both SQLite (87.01% coverage) and PostgreSQL (86.74% coverage) in GitHub Actions. Ruff and MyPy passed. Frontend lint/typecheck/build and 7 unit tests passed. Two Chromium workflows passed after accessibility and account-deletion navigation fixes.
- Phase 6: Migration upgrade and schema drift checks passed. Python dependency audit and npm audit found zero known vulnerabilities at verification. Desktop/mobile screenshots and PDF export inspected. All four GitHub Actions jobs passed: backend, frontend, secret scan and containers, including Docker builds, Compose startup and readiness. The PostgreSQL timestamp comparison regression is fixed and verified. See [the completed verification run](https://github.com/JumayevJ/PhishGuard-AI/actions/runs/48084373357).
- No remote deployment is authorized or configured.

## Measured performance

Local HTTP benchmark: 24 URL scans, concurrency 4, zero errors; p50 37.66 ms, p95 3146.88 ms, mean 560.72 ms. This run includes cold model loading and SQLite persistence. It is a small development measurement, not a production capacity claim. See `docs/benchmark.json`.

## Remaining scope and configuration

- PhishTank/OpenPhish/VirusTotal remain disabled. Phishing.Database is refreshed every 12 hours in Docker, with hashed exact-URL matching and explicit missing/stale status.
- SMTP credentials and a verified sender are required for password recovery and verification delivery. Tests use a controlled SMTP fixture, not a real provider.
- Email ML, temporal/cross-corpus validation, broad hyperparameter tuning, validated hybrid score fusion and multilingual claims remain future research.
- Bulk asynchronous scans and queued exports are deferred because current inputs/exports are bounded and synchronous. Celery currently performs tracked retention cleanup.
- Production HTTPS, backup automation, external monitoring and independent penetration testing require deployment infrastructure and operator work.
- `ANALYST` is a recognized role with the same private-scan permissions as `USER`; it does not grant cross-user access.
- Trusted model binaries are local-only and excluded from Git. A fresh checkout runs honestly in heuristic-only mode until the operator trains/installs an artifact.
- One upstream TestClient deprecation warning is present for HTTPX compatibility; all tests pass.
