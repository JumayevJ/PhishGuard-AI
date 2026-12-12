# PhishGuard AI

**Understand the evidence before you trust the message.**

PhishGuard AI is a defensive URL and email investigation platform. It combines offline lexical inspection, explainable security rules and optional locally trained classifiers with a private investigation history. It never opens submitted URLs or executes email attachments.

> A low-risk result does not guarantee safety. Heuristic scores are rule weights, not calibrated probabilities. Model estimates, when available, are reported separately.

![PhishGuard AI desktop workspace](docs/screenshots/dashboard.png)

The screenshot shows two actual scans of controlled test inputs, not live threat incidents. [Mobile workspace](docs/screenshots/mobile.png).

## What works

- Account registration, Argon2id password hashing, short-lived access tokens, rotating refresh cookies, replay detection and immediate session revocation.
- URL analysis: hostname structure, IP addresses, encoding, internationalized domains, deceptive brand references, unusual ports and account-related language.
- Email analysis: pasted text/HTML or bounded `.eml` upload, sender/Reply-To mismatches, urgency, credential and financial requests, link-label mismatches and attachment metadata.
- Private, searchable scan history with pagination, date/type/risk filters and JSON, CSV and PDF exports.
- Database-backed activity charts, risk distribution and frequent security indicators; honest empty states.
- Scoped, hashed API keys, audited administrator role/status changes, operational health and scheduled retention cleanup.
- Reproducible URL and email training pipelines with disjoint domain/campaign partitions, model comparison, separate probability calibration and held-out evaluation.
- Responsive React workspace with keyboard navigation, safe text rendering and explicit model/provider limitations.

Docker includes a reputation updater that downloads the MIT-licensed [Phishing.Database active URL feed](https://github.com/Phishing-Database/Phishing.Database) every 12 hours. Scans match URL hashes locally. User-submitted URLs are never sent to the provider. [Provider license](docs/PHISHING_DATABASE_LICENSE.txt).

A current exact match produces LIKELY PHISHING, including for links embedded in emails. A missing match cannot establish safety. Snapshots older than 48 hours are marked stale and excluded from verdicts. Weak lexical evidence produces INCONCLUSIVE. The numeric score continues to represent lexical rule weights, so a feed match can warn even with a zero rule score. The Threat Intelligence page shows feed availability.

Known IP-logging domains (`2no.co`, `iplogger.org`, `iplogger.com`, `yip.su`) produce a HIGH RISK privacy warning without being opened. This identifies a tracking service; the destination behind an individual link remains unverified. Domain associations were reviewed on December 11 using [BuiltWith's IPLogger redirect profile](https://builtwith.com/redirects/iplogger.org) and [IPTrackerOnline's IP-grabber guide](https://www.iptrackeronline.com/blog/is-this-link-an-ip-grabber/).

A retrained hostname model is bundled and raises HIGH RISK at a conservative 0.98 score threshold. Root slashes, paths and query formatting no longer change its score. Held-out tests produced 10 false warnings among 20,196 legitimate hosts and detected 76.39% of current-feed test hosts; these are dataset results, not a guarantee for new attacks. See the [model card](docs/MODEL_CARD.md). SMTP-backed password recovery and email verification require configuration.

## Stack and structure

Python 3.12, FastAPI, SQLAlchemy, Alembic, PostgreSQL, Redis, Celery, scikit-learn, React, TypeScript, Vite, Tailwind CSS, composable Radix UI primitives, TanStack Query, React Hook Form, Zod, Recharts, Docker and Nginx. Exact dependency versions are in the manifests and npm lockfile.

```text
backend/app/       API, schemas, repositories, services, security, models, workers
backend/alembic/   Versioned database migrations
backend/tests/     Integration, authorization, scanner and lifecycle tests
frontend/src/      Public pages and authenticated security workspace
frontend/tests/    Playwright browser workflows
ml/training/      Dataset acquisition, grouped experiments and calibration
ml/artifacts/     Operator-owned model artifacts and metadata
ml/reports/       Actual experiment metrics and figures
infrastructure/   Nginx and container configuration
scripts/          Environment initialization, local startup and verification
docs/             Architecture, threat model, research and deployment guides
```

```mermaid
flowchart LR
    Browser[React workspace] --> Proxy[Nginx]
    Proxy --> API[FastAPI modular monolith]
    API --> Auth[Authentication and authorization]
    API --> Scanner[Offline feature extraction and rules]
    Scanner --> ML[Trusted local model inference]
    API --> DB[(PostgreSQL)]
    API --> Redis[(Redis rate limits)]
    Scheduler[Celery beat] --> Redis
    Redis --> Worker[Retention worker]
    Worker --> DB
```

## Start with Docker

Prerequisites: Docker Engine with Compose, Git and Python for generating local secrets.

```bash
git clone https://github.com/JumayevJ/PhishGuard-AI.git
cd PhishGuard-AI
python scripts/init_env.py
docker compose up --build
```

Open **http://localhost:8080**. Register your own account. Database migrations run before the API starts. There are no default administrator credentials. PostgreSQL and Redis have no published host ports.

### Kali Linux on WSL2

Run `docker compose version` first. If Docker reports `unknown command: docker compose` or `unknown flag: --build`, install the CLI plugin from the Kali package repository with `sudo apt update && sudo apt install docker-compose`. Confirm that `docker compose version` now prints a version.

Run `sudo docker info` separately to check the engine. If it cannot connect to the daemon and Kali uses systemd, start the service with `sudo systemctl start docker` and retry. If only the unprivileged command gets a socket permission error, use `sudo docker compose` for the commands below.

From the project directory, `python3 scripts/init_env.py` preserves an existing environment file. Start the stack with `sudo docker compose up -d --build --wait`, then check `curl --fail http://localhost:8080/ready`. A ready response means the API can reach PostgreSQL and Redis. Open http://localhost:8080 in the browser.

```bash
docker compose exec backend python -m app.cli create-admin --email you@example.com --username Administrator
```

The command prompts for a password without echoing it. To promote a validated local model:

```bash
docker compose exec backend python -m app.cli register-model url
```

## Local development without Docker

SQLite and in-process rate limits are supported for development only. Production configuration requires PostgreSQL, Redis and HTTPS.

```bash
python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows PowerShell instead: .venv\Scripts\Activate.ps1
pip install -r backend/requirements.txt -r backend/requirements-dev.txt
python scripts/init_env.py
```

Set `PUBLIC_ORIGIN=http://localhost:5173` in `.env`. Load `.env` for the migration command or set `SECRET_KEY` in your environment; use the same generated secret for the API.

```bash
python scripts/migrate.py
python scripts/run_api.py
# In another terminal:
cd frontend
npm ci --ignore-scripts
npm run dev
```

Open **http://localhost:5173**. Interactive API documentation is at **http://127.0.0.1:8000/docs** in development.

## Configuration

| Variable | Purpose |
| --- | --- |
| `SECRET_KEY` | Unique random signing key, at least 32 characters; generated by initialization script |
| `DATABASE_URL` | PostgreSQL connection; Compose supplies it; local default is SQLite |
| `POSTGRES_PASSWORD` | Generated database credential; never commit `.env` |
| `REDIS_URL` | Shared rate limits and Celery broker; required in production |
| `PUBLIC_ORIGIN` | Exact browser origin used for CORS and cookie CSRF checks |
| `COOKIE_SECURE` | Enable for HTTPS; mandatory in production |
| `ENVIRONMENT` | `development` or `production` security checks |
| `DOCS_ENABLED` | Interactive API documentation; production override disables it |
| `MODEL_DIR` | Trusted local artifact directory; no public upload endpoint |
| `RETENTION_DAYS` | Scan retention, default 90; requires worker and scheduler |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM` | Optional STARTTLS mail delivery |

## Training and evaluation

```bash
python ml/training/acquire.py
python ml/training/retrain_url.py
```

The acquisition script downloads the [UCI PhiUSIIL dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset), created by Arvind Prasad and Shalini Chandra (2024), under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). It records provenance and a checksum. The trainer uses only URL strings; it does not reuse webpage-derived features or contact destinations.

The hostname trainer writes reviewable candidates to `.tools/url-v2/` and records source checksums and domain-disjoint evaluation. It does not replace the bundled model automatically. The historical `train.py` experiment is retained for research. Email training requires an independently licensed phishing email dataset with `text,label,group` columns and provenance:

```bash
python ml/training/train.py --kind email --data /path/emails.csv --provenance /path/provenance.json
```

See [methodology](docs/ML_METHODOLOGY.md), [research report](docs/RESEARCH_REPORT.md) and [model card](docs/MODEL_CARD.md). Actual output is saved in `ml/reports/`; no synthetic fixture is presented as an accuracy benchmark. The reviewed URL v2 binary and metadata are included in Git; raw datasets and other model binaries remain excluded. Rebuild the backend container after changing an artifact. The derived URL model is CC BY 4.0 with dataset attribution in the model card.

## Verification

```bash
ruff check backend ml/training scripts
ruff format --check backend ml/training scripts
mypy backend/app --config-file backend/pyproject.toml
pytest backend/tests -c backend/pyproject.toml
pip-audit -r backend/requirements.txt
python scripts/check_secrets.py
cd frontend
npm run lint
npm run typecheck
npm test
npm run build
npx playwright install chromium
npm run test:e2e
```

Browser tests require the development API at port 8000 with `PUBLIC_ORIGIN=http://localhost:5173`. Playwright starts Vite. CI additionally runs PostgreSQL integration tests and container startup checks. See [implementation status](IMPLEMENTATION_STATUS.md) for actual verification results and remaining limitations.

## Security and deployment

- Submitted URLs remain inert and defanged. No DNS, HTTP crawling, attachment execution or remote image loading occurs.
- Raw email content, subjects, URL paths, credentials and query values are not retained; derived indicators and defanged domains remain in reports.
- Refresh cookies are HttpOnly and SameSite Strict; production adds Secure. Cookie endpoints require an exact origin and double-submit CSRF token. Access tokens stay in memory.
- Every scan/report query enforces ownership. Administrator access does not bypass private scan ownership.
- Nginx adds CSP and request-size limits. API limits streamed bodies independently. Logs omit query strings, tokens and user content.

Read the [threat model](docs/THREAT_MODEL.md), [privacy guide](docs/PRIVACY.md) and [EC2 deployment runbook](docs/DEPLOYMENT.md). Deployment requires operator-managed HTTPS, backups and credentials. No automatic public deployment is configured.

## Roadmap and limits

Complete provider-specific licensing and integration reviews; evaluate a licensed phishing email corpus; expand multilingual and temporal evaluation; add asynchronous bulk workloads only when justified; improve model explanations and monitoring. Heuristics can miss subtle attacks and flag legitimate messages. See the research report for sampling and generalization limits.

## Contributing and license

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Application code is MIT licensed; dataset licenses and third-party library licenses remain separate. Icons are from Lucide (ISC); Radix primitives and the shadcn/ui component ownership approach are MIT licensed. No third-party brand artwork is embedded.
