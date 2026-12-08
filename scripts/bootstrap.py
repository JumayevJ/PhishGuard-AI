"""Resolve stable package releases once; the generated manifests pin exact versions."""

import json
import pathlib
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
PYTHON = [
    "fastapi",
    "uvicorn",
    "pydantic-settings",
    "sqlalchemy",
    "alembic",
    "psycopg",
    "redis",
    "celery",
    "argon2-cffi",
    "PyJWT",
    "email-validator",
    "python-multipart",
    "httpx",
    "reportlab",
    "scikit-learn",
    "pandas",
    "numpy",
    "scipy",
    "joblib",
    "matplotlib",
    "tldextract",
]
DEV = ["pytest", "pytest-cov", "ruff", "mypy", "pip-audit"]


def get(url):
    with urllib.request.urlopen(url, timeout=60) as response:
        return json.load(response)


def main():
    for filename, names in [
        ("requirements.txt", PYTHON),
        ("requirements-dev.txt", DEV),
    ]:
        lines = []
        for name in names:
            version = get(f"https://pypi.org/pypi/{name}/json")["info"]["version"]
            extra = "[binary]" if name == "psycopg" else ""
            lines.append(f"{name}{extra}=={version}")
        (ROOT / "backend" / filename).write_text("\n".join(lines) + "\n")
    groups = {
        "dependencies": [
            "react",
            "react-dom",
            "react-router-dom",
            "@tanstack/react-query",
            "react-hook-form",
            "@hookform/resolvers",
            "zod",
            "recharts",
            "lucide-react",
            "clsx",
            "tailwind-merge",
            "@radix-ui/react-slot",
        ],
        "devDependencies": [
            "typescript",
            "vite",
            "@vitejs/plugin-react",
            "@types/react",
            "@types/react-dom",
            "@types/node",
            "tailwindcss",
            "@tailwindcss/vite",
            "vitest",
            "jsdom",
            "@testing-library/react",
            "@testing-library/jest-dom",
            "@playwright/test",
            "eslint",
            "@eslint/js",
            "typescript-eslint",
            "eslint-plugin-react-hooks",
            "eslint-plugin-react-refresh",
            "globals",
        ],
    }
    package = {
        "name": "phishguard-web",
        "version": "0.1.0",
        "private": True,
        "type": "module",
        "scripts": {
            "dev": "vite --host 127.0.0.1",
            "build": "tsc -b && vite build",
            "typecheck": "tsc -b",
            "lint": "eslint .",
            "test": "vitest run",
            "test:e2e": "playwright test",
            "preview": "vite preview --host 127.0.0.1",
        },
    }
    for group, names in groups.items():
        package[group] = {
            name: get("https://registry.npmjs.org/" + name)["dist-tags"]["latest"] for name in names
        }
    package["devDependencies"]["typescript"] = "5.9.3"  # Compatible with typescript-eslint.
    (ROOT / "frontend").mkdir(exist_ok=True)
    (ROOT / "frontend/package.json").write_text(json.dumps(package, indent=2) + "\n")
    npm = get("https://registry.npmjs.org/npm/latest")
    target = ROOT / ".tools"
    target.mkdir(exist_ok=True)
    urllib.request.urlretrieve(npm["dist"]["tarball"], target / "npm.tgz")
    import tarfile

    with tarfile.open(target / "npm.tgz") as archive:
        archive.extractall(target, filter="data")
    print("Exact dependency manifests and local npm CLI prepared.")


if __name__ == "__main__":
    main()
