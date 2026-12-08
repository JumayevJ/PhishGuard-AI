# Verification record

Local checks completed on 8 December 2026 (Asia/Tashkent).

| Check | Actual outcome |
| --- | --- |
| Backend tests | 44 passed; 86.89% total coverage |
| Ruff lint and formatting | Passed |
| MyPy | Passed across 20 application source files |
| SQLite migration upgrade and Alembic drift check | Passed |
| Frontend ESLint, TypeScript and Vite production build | Passed |
| Vitest | 7 passed across 2 files |
| Chromium Playwright | 2 workflows passed, including desktop/mobile, reload/refresh, exports and account deletion |
| Python environment dependency audit | No known vulnerabilities after upgrading the local package installer |
| npm audit | No known vulnerabilities |
| Publishable-file credential pattern check | Passed |
| Desktop/mobile screenshots | Inspected; real scans of controlled example inputs |
| Docker builds, Compose startup and readiness | Passed in GitHub Actions |
| PostgreSQL integration | Initial run found a date/string comparison mismatch; fixed with an indexed UTC timestamp predicate, full rerun pending |
| PDF layout | Rendered and visually inspected; compact report and page footer verified |

The browser tests use actual backend requests and database records. Unit tests include intentional test credentials; no real credentials are committed. The model serialization test uses a synthetic fixture strictly to verify serialization, not as an accuracy benchmark. Research measurements use the licensed UCI dataset.

`docs/dependency-audit.json` records the Python dependency audit. `docs/benchmark.json` records a 24-request local HTTP benchmark with four concurrent callers and zero errors; cold loading accounts for the long tail. Coverage excludes no application modules. The CLI has low direct test coverage and remains operator-only.

No public server was deployed. No independent penetration test, live SMTP delivery, real external reputation lookup or production load test is claimed.
