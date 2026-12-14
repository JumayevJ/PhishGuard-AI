"""Compare local deployments using identical requests and disposable accounts."""

import argparse
import concurrent.futures
import json
import math
import time
import uuid
from pathlib import Path

import httpx


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", default="http://localhost:8080/api/v1")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    password = uuid.uuid4().hex
    with httpx.Client(timeout=60) as client:
        response = client.post(
            args.base + "/auth/register",
            json={
                "email": f"measurement-{uuid.uuid4().hex}@example.com",
                "username": "Measurement",
                "password": password,
            },
        )
        response.raise_for_status()
        headers = {"Authorization": "Bearer " + response.json()["access_token"]}

        def measure(method, path, payload=None):
            start = time.perf_counter()
            result = client.request(method, args.base + path, headers=headers, json=payload)
            elapsed = (time.perf_counter() - start) * 1000
            return elapsed, result

        def batch(function):
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                results = list(pool.map(function, range(24)))
            times = sorted(elapsed for elapsed, _ in results)
            return {
                "requests": 24,
                "concurrency": 4,
                "p50_ms": times[math.ceil(len(times) * 0.5) - 1],
                "p95_ms": times[math.ceil(len(times) * 0.95) - 1],
                "errors": sum(not result.is_success for _, result in results),
            }

        try:
            elapsed, first = measure("POST", "/scan/url", {"url": "https://example.com/"})
            first.raise_for_status()
            report = {
                "first_scan_ms": elapsed,
                "first_scan_mode": first.json()["analysis_mode"],
                "model_version": first.json()["model_version"],
                "url": batch(
                    lambda i: measure(
                        "POST", "/scan/url", {"url": f"https://example.com/research/{i}"}
                    )
                ),
                "history": batch(lambda _: measure("GET", "/scans")),
                "dashboard": batch(lambda _: measure("GET", "/analytics/overview")),
                "scope": "Local HTTP, PostgreSQL and Redis, 25 scans per disposable account. First scan separated from warm requests. The API preloads its model during startup, so first-scan latency excludes model loading. A small sample, not a capacity claim.",
            }
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(report, indent=2) + "\n")
            print(json.dumps(report, indent=2))
        finally:
            client.request(
                "DELETE", args.base + "/auth/me", headers=headers, json={"password": password}
            ).raise_for_status()


if __name__ == "__main__":
    main()
