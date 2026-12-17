# PhishGuard AI

**A defensive investigation workspace for suspicious URLs and emails.**

PhishGuard AI helps users inspect suspicious messages without visiting the submitted links. It combines lexical rules, a locally bundled hostname classifier, and a cached phishing reputation feed to surface evidence, not to declare that a message is safe.

The application includes a React workspace, a FastAPI backend, private investigation history, and an experimental machine-learning pipeline with documented evaluation.

![PhishGuard AI dashboard showing risk distribution, recent investigations, and detected indicators for two controlled test scans](docs/screenshots/dashboard.png)

*Existing repository screenshot using controlled test inputs, not production traffic.* [Mobile view](docs/screenshots/mobile.png).

[Quick start](#quick-start) · [Architecture](#architecture) · [Model methodology](docs/ML_METHODOLOGY.md) · [API reference](docs/API.md)

## Implemented capabilities

| Capability | What the application does |
| --- | --- |
| URL analysis | Examines URL structure and lexical indicators, uses the bundled hostname model when available, and checks exact URL hashes against a fresh local reputation snapshot. |
| Email analysis | Analyzes pasted text or bounded `.eml` files for sender mismatches, urgency, link-label discrepancies, and other indicators. Attachment contents are not executed. |
| Investigation workspace | Stores derived reports in private, filtered and paginated history; displays scan analytics and offers JSON, CSV, and PDF exports. |
| Authentication | Registration, Argon2id password hashing, access tokens, rotating refresh sessions, and scoped API keys. |
| Administration | Role and status changes with audit records, operational health views, and scheduled retention cleanup. |
| ML workflow | Dataset acquisition, domain-grouped training and evaluation, probability calibration, model metadata, checksum validation, and explicit fallback when inference is unavailable. |

**Safety boundary:** submitted URLs are not opened or crawled. The feed updater downloads a fixed external feed; submitted URLs are compared locally and are not sent to the provider. A low score does not guarantee safety. Lexical scores are rule weights, not probabilities; the hostname model cannot inspect webpage content. Email ML inference remains unavailable without a validated email artifact.

## Quick start

The preferred development setup uses Docker Compose. Install Git, Python, and Docker with the Compose plugin.

```bash
git clone https://github.com/JumayevJ/PhishGuard-AI.git
cd PhishGuard-AI
python scripts/init_env.py
docker compose up --build
```

Open [http://localhost:8080](http://localhost:8080) and register your own account. The initialization script creates a local `.env` with unique generated secrets and leaves an existing file unchanged. Database migrations are applied by the Compose migration service. The frontend is bound to loopback by default; PostgreSQL and Redis are not published to the host.

For readiness and container troubleshooting:

```bash
docker compose ps
docker compose logs backend
```

The application exposes `GET /health` and `GET /ready`; the latter checks the database and configured Redis dependency. See the [deployment runbook](docs/DEPLOYMENT.md) for production configuration and troubleshooting.

### Try a controlled investigation

1. Register or sign in locally.
2. Open the URL Scanner and submit `https://example.com` (a reserved example domain).
3. Review the classification, rule indicators, model estimate or unavailability message, and reputation-feed status. Do not treat any classification as proof that a URL is safe.
4. Analyze a harmless test email, then open Scan History and export one report.

The API equivalent is an authenticated `POST /api/v1/scan/url` with JSON `{"url":"https://example.com"}`. See the [API reference](docs/API.md) for authentication, other endpoints and response formats.

### Local development without Docker

Use Python 3.12 or later and a Node.js version compatible with the frontend dependencies. Local SQLite and in-process rate limits are development options, not production infrastructure.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r backend/requirements.txt -r backend/requirements-dev.txt
python scripts/init_env.py
```

On Windows PowerShell, activate with `.\.venv\Scripts\Activate.ps1` instead of `source`. Set `PUBLIC_ORIGIN=http://localhost:5173` in the generated `.env` before running both scripts below:

```bash
python scripts/migrate.py
python scripts/run_api.py
```

In a second terminal, from the repository root:

```bash
cd frontend
npm ci --ignore-scripts
npm run dev
```

Open [http://localhost:5173](http://localhost:5173). Development OpenAPI documentation is available at [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs).

## Architecture

```mermaid
flowchart LR
    UI["React workspace"] --> PROXY["Nginx (Docker)"]
    PROXY --> API["FastAPI"]
    API --> AUTH["Authentication and authorization"]
    API --> SCAN["Offline scanner"]
    SCAN --> MODEL["Local hostname model"]
    SCAN --> FEED["Local reputation snapshot"]
    API --> DB[("PostgreSQL / dev SQLite")]
    API --> REDIS[("Redis")]
    BEAT["Celery beat"] --> REDIS
    REDIS --> WORKER["Retention worker"]
    WORKER --> DB
```

**Backend:** Python, FastAPI, SQLAlchemy, Alembic, PostgreSQL, Redis and Celery.  
**ML:** scikit-learn, pandas, NumPy, joblib.  
**Frontend:** React, TypeScript, Vite, TanStack Query, Tailwind CSS, Recharts.  
**Delivery:** Docker Compose, Nginx and GitHub Actions.

| Directory | Responsibility |
| --- | --- |
| [`backend/app/`](backend/app/) | API, domain entities, scanners, security, persistence, and workers |
| [`backend/alembic/`](backend/alembic/) | Versioned relational schema migrations |
| [`backend/tests/`](backend/tests/) | API, authentication, scanner, model and lifecycle tests |
| [`frontend/`](frontend/) | Public pages, authenticated workspace and browser tests |
| [`ml/training/`](ml/training/) | Dataset acquisition, training and grouped evaluation |
| [`ml/artifacts/`](ml/artifacts/) | Bundled trusted model and metadata |
| [`ml/reports/`](ml/reports/) | Experiment reports |
| [`scripts/`](scripts/) | Initialization, migration, run and verification helpers |

## Configuration

Use [`.env.example`](.env.example) as the reference. Do not commit a generated `.env`. The examples below are local-only, not production secrets.

| Variable | Safe example or action |
| --- | --- |
| `ENVIRONMENT` | `development` |
| `SECRET_KEY` | Generate with `python scripts/init_env.py`; minimum 32 characters |
| `POSTGRES_PASSWORD` | Generated by the initialization script |
| `DATABASE_URL` | Compose supplies PostgreSQL; local default is `sqlite:///./phishguard.db` |
| `REDIS_URL` | Supplied in Compose; optional for local development |
| `PUBLIC_ORIGIN` | `http://localhost:8080` (Compose) or `http://localhost:5173` (Vite) |
| `COOKIE_SECURE` | `false` for local HTTP; required as `true` in production |
| `DOCS_ENABLED` | `true` locally |
| `RETENTION_DAYS` | `90` |
| `MODEL_DIR` | `../ml/artifacts` relative to the backend process |
| `REPUTATION_PATH` | Local snapshot path, configured by Compose |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM` | Leave unset locally unless configuring a real mail provider |

Optional local administrator account:

```bash
docker compose exec backend python -m app.cli create-admin --email admin@example.com --username Administrator
```

The command prompts for a password; there are no default administrator credentials. Use only operator-trusted model files: joblib artifacts are executable serialization formats, not safe arbitrary uploads.

## Model and evaluation

The repository includes a hostname model, evaluation reports, a model card, and scripts for dataset acquisition and candidate retraining:

```bash
python ml/training/acquire.py
python ml/training/retrain_url.py
```

The acquisition and retraining process requires network access and suitable datasets; review their provenance before use. Candidate retraining does not automatically replace the bundled model. The older experiment and email training path remain available; email model validation requires a licensed, suitable corpus.

Read the [dataset card](docs/DATASET_CARD.md), [model card](docs/MODEL_CARD.md), [methodology](docs/ML_METHODOLOGY.md), and [research notes](docs/RESEARCH_REPORT.md) for exact dataset splits, threshold rationale, reports, and limitations. Dataset-specific metrics are intentionally not presented here as real-world guarantees.

## Tests and quality checks

After installing the development dependencies:

```bash
ruff check backend ml/training scripts
ruff format --check backend ml/training scripts
mypy backend/app --config-file backend/pyproject.toml
pytest backend/tests -c backend/pyproject.toml
python scripts/check_secrets.py
```

From `frontend/` after installing its dependencies:

```bash
npm run lint
npm run typecheck
npm test
npm run build
npx playwright install chromium
npm run test:e2e
```

Browser tests require the local API at port 8000 with `PUBLIC_ORIGIN=http://localhost:5173`; Playwright starts Vite. The repository also contains PostgreSQL integration and container checks.

**Verification:** the [December 14, 2026 GitHub Actions run](https://github.com/JumayevJ/PhishGuard-AI/actions/runs/49393845760) completed successfully for backend, frontend, secret scan and container jobs at commit `adf6253`. Commands above were reviewed against source, scripts, manifests and CI configuration; the full stack was not rerun independently during this documentation review. See [implementation status](IMPLEMENTATION_STATUS.md) for historical results and caveats.

## Current limitations and roadmap

- Classification is indicative, not a diagnosis: evaluate on temporally separated and diverse datasets, including ordinary sites and multilingual inputs.
- Only a fresh local reputation snapshot contributes exact matches; an unavailable, stale, or missing match is not evidence of safety.
- Email ML, wider provider integrations and bulk asynchronous analysis require additional validation or implementation.
- Mail delivery requires configured SMTP; production requires operator-managed HTTPS, PostgreSQL, Redis, backups and monitoring. No public deployment is claimed.

## Further documentation

[Architecture](docs/ARCHITECTURE.md) · [Database](docs/DATABASE.md) · [Threat model](docs/THREAT_MODEL.md) · [Privacy](docs/PRIVACY.md) · [Deployment](docs/DEPLOYMENT.md) · [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

The existing application [license](LICENSE) is MIT. Dataset and third-party licensing is documented separately in the model and dataset cards.
