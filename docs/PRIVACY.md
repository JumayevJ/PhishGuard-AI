# Privacy and retention

The application stores account email and display name, password hashes, session/token hashes, derived scan evidence, defanged domains, attachment extensions/types/sizes and operational timestamps. It does not persist raw email text, subjects, attachment payloads, URL credentials, paths or query values. It does not call external reputation services or load remote email resources.

Scan history is private to its owner, including for administrators. Administrators see account metadata, aggregate platform counts, operational state and sanitized audit records. Scoped API keys can read only their owner's scans.

Users can delete individual scans or delete their account with password confirmation. Foreign-key cascades remove private records. Privileged audit records retain the action while the deleted actor reference becomes null. Daily retention removes scans older than `RETENTION_DAYS` when Celery worker and beat are running. Operators must separately configure encrypted backup retention and deletion policies.

Operational logs intentionally omit raw requests, query strings, email addresses and tokens. SMTP delivery sends only account action links to the configured provider. Before public deployment, publish the operator's contact, jurisdiction-specific privacy terms, retention periods and data processing agreements where applicable.
