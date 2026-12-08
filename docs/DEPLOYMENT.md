# Deployment runbook: Docker on AWS EC2

This runbook describes operator-managed deployment. No server or cloud resources are created automatically. Complete the verification steps before accepting public traffic.

## Prepare the host

Use a maintained Linux distribution on an EC2 instance with sufficient memory for the API and local model (start with 2 vCPU / 4 GB for a small demonstration; measure your workload). Attach encrypted storage, enable instance metadata service v2 and use an IAM role with only the permissions needed for encrypted backup storage. Avoid static cloud credentials.

Install Docker Engine and its Compose plugin from the official distribution instructions. Restrict SSH to an administrator IP or use AWS Systems Manager Session Manager. Permit inbound 443 and port 80 only for HTTPS redirection/certificate issuance. Do not open PostgreSQL 5432, Redis 6379, API 8000 or frontend 8080 publicly.

Clone the repository and check out a reviewed immutable commit. Run `python3 scripts/init_env.py`, restrict `.env` to the deployment account (`chmod 600 .env`), and set:

```text
ENVIRONMENT=production
PUBLIC_ORIGIN=https://security.example.com
COOKIE_SECURE=true
DOCS_ENABLED=false
```

Keep the generated signing and database secrets. Configure SMTP only if mail-based account actions are needed. Store secrets in a secret manager or protected environment file outside Git. Never echo them into shell history or CI logs.

## HTTPS and reverse proxy

Point DNS to the instance or a managed load balancer. Install a trusted TLS certificate using your certificate manager/ACME client. The Compose frontend binds only `127.0.0.1:8080`; place a host Nginx/Caddy proxy or managed TLS endpoint in front of it.

Example host Nginx server after certificates are provisioned:

```nginx
server {
    listen 443 ssl;
    server_name security.example.com;
    ssl_certificate /etc/letsencrypt/live/security.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/security.example.com/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    client_max_body_size 1100k;
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_read_timeout 30s;
    }
}
server {
    listen 80;
    server_name security.example.com;
    return 301 https://security.example.com$request_uri;
}
```

Set `PUBLIC_ORIGIN` to the exact HTTPS origin. Refresh/logout reject other origins. Never enable arbitrary forwarded-IP trust; current application IP rate limiting aggregates proxy traffic. Configure and test a trusted proxy policy before scaling to many users behind a shared proxy.

## Start and verify

```bash
docker compose -f docker-compose.yml -f docker-compose.prod.yml config --quiet
docker compose -f docker-compose.yml -f docker-compose.prod.yml up --build -d
docker compose exec backend alembic current
docker compose exec backend python -m app.cli create-admin --email you@example.com --username Administrator
curl --fail https://security.example.com/ready
```

Check health, registration/login, secure cookies, refresh rotation, ownership isolation, exports, worker/scheduler state and retention. Confirm `/docs` and `/openapi.json` are disabled. External threat intelligence remains disabled. Email delivery requires outbound SMTP reachability from the backend network and a verified sender account.

Only trusted locally trained model artifacts belong in `ml/artifacts`. Train with the pinned dependencies, record provenance and metrics, then rebuild the backend image. The inference directory should be read-only. Register metadata with `python -m app.cli register-model url` and restart API workers after replacing artifacts.

## Backups and restore

Encrypt backups at rest and in transit. Schedule backups and test restoration into a separate database regularly. Never include backups in the repository.

```bash
docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' > phishguard.backup
# Restore into an intentionally prepared replacement database, with application writers stopped:
docker compose exec -T db sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --no-owner --no-acl' < phishguard.backup
```

Maintain a documented backup retention period. Account deletion cannot remove records from immutable backups until those backups expire. Back up reviewed model artifacts, provenance and the exact deployment commit separately from database data. Redis persistence supports the broker but is not a substitute for PostgreSQL backups.

## Updates and rollback

1. Record the running commit and image digests; take and verify a database backup.
2. Review migrations and release notes. Run CI, dependency audits and container tests.
3. Build the new images from a reviewed commit. Apply migrations in a maintenance window.
4. Restart services and run the smoke checks above.
5. If rollback is needed, stop writers and restore the prior application image. Restore the database backup if schema compatibility requires it. Do not blindly downgrade destructive migrations.

Monitor readiness, HTTP error rates/latency, disk growth, database connections, Redis memory, failed jobs and certificate expiry. Logs are structured and omit sensitive content. Alerting, external backups, TLS automation, cloud credentials and production load testing are operator responsibilities; they are not provisioned by this repository.
