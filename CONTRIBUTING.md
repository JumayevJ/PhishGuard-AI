# Contributing

Create a focused branch and explain the user-visible behavior being changed. Keep scanners offline, reports private and ML claims backed by reproducible experiments. Do not introduce hidden outbound lookups, hardcoded credentials or placeholder analytics.

Run backend Ruff, MyPy and Pytest; frontend lint, typecheck, Vitest and build; and relevant Playwright workflows. Add adversarial tests for security-sensitive changes. Update migrations when changing models and verify upgrade/schema drift checks. Keep dependency versions pinned and review audit findings.

Never commit `.env`, local databases, raw datasets, private messages or untrusted model artifacts. Dataset additions require source attribution, license review, label definitions and leakage analysis. Distinguish measured results from research proposals in documentation.
