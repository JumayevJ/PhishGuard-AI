# Architecture

PhishGuard is a modular monolith. `api/` handles HTTP and dependencies; `schemas/` validates inputs; `repositories/` enforces scan ownership and persistence; `services/` performs analysis, mail and exports; `security/` owns credentials and limits; `ml/` is shared with training. `workers/` performs retention maintenance.

The browser talks to Nginx on the same origin. Nginx serves the Vite build and proxies the versioned API. PostgreSQL stores accounts, derived reports and audit records. Redis provides shared fixed-window rate limits and a JSON-only Celery broker. A single Celery beat schedules daily retention. Simple scans and bounded exports are synchronous, avoiding unnecessary queue latency.

## Request lifecycle

1. A bounded-body ASGI layer rejects oversized input before parsing.
2. Schema validation rejects unexpected fields. Authorization resolves a current, active user and an unrevoked server-side session.
3. Scanners compute offline features without network access. Optional trusted models return a separate probability estimate.
4. Repositories persist only sanitized inputs and derived findings in one database transaction.
5. Responses include analysis mode, evidence, limitations and a correlation ID. Logs contain route templates and timing only.

## Reliability

Database pooling uses pre-ping. Rate-limit failures fail closed when Redis is configured. ML load/inference failures degrade to disclosed heuristic-only analysis. Email delivery errors return an explicit service-unavailable error. A separate reputation service downloads the fixed Phishing.Database feed and atomically replaces a shared hash snapshot. API scans only read the snapshot, and continue with disclosed missing/stale status if it is unavailable. A missing match cannot establish safety.

The retention task records status, is safe to repeat after completion and uses bounded execution time. A failed transaction rolls back deletion; the job is marked failed. It does not currently support bulk analysis or provider refresh tasks. SQLite and process-local rate limits are development fallbacks, not distributed production controls.
