# Security threat model

## Assets and boundaries

Protected assets: account credentials, sessions, private scan history, API keys, model artifacts, database backups and administrator privileges. Untrusted inputs include URLs, HTML, MIME files, request headers and model training datasets. Trust boundaries separate browser, reverse proxy, API, database, Redis, operator CLI, SMTP provider and filesystem model directory.

## Controls and verification

| Threat | Control | Evidence |
| --- | --- | --- |
| SSRF / malicious destinations | Offline lexical analysis; no DNS or HTTP client in scanners | Outbound socket guard in scanner test |
| Stored/reflected XSS | React text escaping, inert defanged URLs, no HTML rendering, CSP | UI inert-text and browser tests |
| SQL injection / IDOR | SQLAlchemy bound expressions and owner predicates for every scan/export | Cross-user and search injection tests |
| CSRF | Refresh/logout exact-origin validation plus double-submit token, SameSite Strict | Missing/wrong-origin tests |
| Credential theft | Argon2id, short access lifetime, HttpOnly refresh cookie, Secure required in production | Hash/cookie/configuration tests |
| Token replay | Atomic refresh consumption, family revocation, server-side session checks | Rotation/reuse test |
| Brute force | IP and account limits; Redis in production, bounded local fallback | Login lockout and limiter tests |
| Malicious uploads | Body and file caps, bounded MIME parts, no file persistence or attachment execution | Oversized/malformed/MIME tests |
| Data leakage | Minimal stored fields, content-free logs, no raw API keys | Database privacy and log tests |
| Privilege escalation | Strict schemas, role checks, reauthentication for admin mutations, audited changes | Mass assignment and admin tests |
| Unsafe serialization | Fixed local artifact paths, metadata schema and checksum; no upload endpoint | Missing/tampered/trusted fixture tests |
| Resource exhaustion | Pagination, request caps, first-50 URL limit, rate limits and Celery time limits | Limits tests and local benchmark |

The model checksum detects corruption but does not establish authenticity if an attacker can replace both metadata and artifact. Protect the entire model directory and use a read-only mount or reviewed container image. Joblib artifacts must originate from your own trusted training process.

## Guidance mapping

These controls address OWASP API Security categories API1 (object authorization), API2 (authentication), API3 (property authorization), API4 (resource consumption), API5 (function authorization), API7 (SSRF) and API8 (configuration). See [OWASP API Security Top 10](https://owasp.org/API-Security/editions/2023/en/0x11-t10/) and [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/) for assessment frameworks. This mapping is not a certification.

## Residual risks

Heuristics and ML can be wrong. Authentication headers in uploaded email have no trusted provenance. Dataset bias and drift limit inference. Proxy-level IP aggregation can cause shared throttling; the app deliberately ignores untrusted forwarded-IP headers. A production operator must configure trusted proxy handling if per-client rate limits are required behind Nginx. Backups can retain deleted records until their own retention expires. SMTP account enumeration timing is not fully hidden. No independent penetration test or production load certification has been performed.
