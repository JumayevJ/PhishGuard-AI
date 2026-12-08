# Database design

SQLAlchemy defines PostgreSQL-compatible tables; JSON columns become JSONB on PostgreSQL. IDs are UUID strings and timestamps are generated in UTC. SQLite is available for local development and fast tests with foreign-key enforcement enabled.

| Table | Purpose and deletion behavior |
| --- | --- |
| users | Unique normalized email, Argon2id hash, role, active/verification flags |
| auth_sessions | Hashed refresh token, family, expiry and revocation; cascades with user |
| action_tokens | Hashed, expiring, one-time reset/verification token; cascades with user |
| scans | Owner, derived report and sanitized input; cascades with user |
| scan_indicators | Queryable derived signals; cascades with scan |
| ml_models | Registry, provenance, checksum and evaluation metadata |
| threat_intelligence | Future provider cache schema; currently unused |
| api_keys | Hash, prefix, scopes, expiry and revocation; cascades with user |
| audit_logs | Sanitized privileged actions; actor becomes null after account deletion |
| background_jobs | Retention execution status; owner becomes null after account deletion |

Indexes cover normalized email, owner/time scan retrieval, session families, token hashes, audit timestamps and indicator joins. Ownership predicates are applied before fetching reports. Raw subjects, message bodies, attachments, credentials and URL query strings are excluded from stored reports.

Run `python scripts/migrate.py`, or `alembic upgrade head` from `backend/` with environment configured. `alembic check` verifies model/schema drift. Back up before schema upgrades. Downgrading the initial migration removes application tables and must never be used as a routine production rollback.
