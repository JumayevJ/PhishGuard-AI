# API reference

The API uses `/api/v1`. Development OpenAPI is available at `/openapi.json` and Swagger at `/docs`. Authentication uses `Authorization: Bearer <access-token>`. Scoped `pg_` keys are accepted only by permitted scan endpoints.

| Area | Endpoints |
| --- | --- |
| Authentication | `POST /auth/register`, `/login`, `/logout`, `/refresh`, `/change-password`, `/forgot-password`, `/reset-password`, `/verification-email`, `/verify-email` |
| Profile | `GET`, `PATCH`, `DELETE /auth/me` |
| Analysis | `POST /scan/url`, `/scan/email`, `/scan/email/upload` |
| History | `GET /scans`, `GET` and `DELETE /scans/{id}` |
| Export | `GET /scans/{id}/report?format=json|csv|pdf` |
| Analytics | `GET /analytics/overview`, `/trends`, `/risk-distribution`, `/indicators` |
| Models | `GET /models`, `/models/active`, `/models/{id}/metrics` |
| Providers | `GET /threat-intelligence/providers`, `/status` |
| API keys | `GET`, `POST /api-keys`; `DELETE /api-keys/{id}` |
| Administration | `GET /admin/users`, `/statistics`, `/audit-logs`, `/system-health`; `PATCH /admin/users/{id}` |
| Infrastructure | `GET /health`, `/ready` (outside version prefix) |

History accepts `page`, `size` (1–100), `search`, `scan_type`, `risk`, `start`, `end` and `sort=newest|oldest|risk`. Dates use ISO 8601. Matching another user's record returns 404. Reports are attachments and never contain raw email bodies.

Cookie refresh and logout require both `Origin: <PUBLIC_ORIGIN>` and `X-CSRF-Token` matching the `pg_csrf` cookie. Refresh tokens rotate atomically. Reuse revokes the entire token family. Password changes and resets revoke all sessions and API keys.

Errors use `{"error":{"code":422,"message":"Invalid input", ...}}`. Validation errors identify fields without echoing input values. Common statuses: 401 invalid session, 403 permission/CSRF failure, 404 inaccessible record, 409 conflict, 413 oversized body, 422 invalid content, 429 rate limit, 503 configured dependency unavailable. `X-Request-ID` supports safe correlation.

URL input is bounded to 8,192 characters; email text to 200,000 characters; `.eml` to 1,000,000 bytes and 101 MIME parts. Only the first 50 extracted destinations are analyzed. Request bodies are bounded independently of Content-Length. API keys are displayed once and stored only as hashes.
