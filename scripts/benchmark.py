"""Measure authenticated local scan latency without printing credentials."""

import concurrent.futures
import json
import pathlib
import statistics
import time
import uuid

import httpx

root = pathlib.Path(__file__).resolve().parents[1]
base = "http://127.0.0.1:8000/api/v1"
password = uuid.uuid4().hex
with httpx.Client(timeout=30) as client:
    registration = client.post(
        base + "/auth/register",
        json={
            "email": f"benchmark-{uuid.uuid4().hex}@example.com",
            "username": "Benchmark",
            "password": password,
        },
    )
    registration.raise_for_status()
    token = registration.json()["access_token"]
    headers = {"Authorization": "Bearer " + token}

    def scan(index):
        start = time.perf_counter()
        response = client.post(
            base + "/scan/url",
            headers=headers,
            json={"url": f"https://example.com/research/{index}"},
        )
        return (time.perf_counter() - start) * 1000, response.status_code

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(scan, range(24)))
    times = sorted(x[0] for x in results)
    report = {
        "requests": len(times),
        "concurrency": 4,
        "mean_ms": statistics.mean(times),
        "p50_ms": statistics.median(times),
        "p95_ms": times[int(0.95 * (len(times) - 1))],
        "errors": sum(status != 201 for _, status in results),
        "scope": "Local HTTP scan endpoint; includes database persistence and current model inference. Not a scale claim.",
    }
    (root / "docs/benchmark.json").write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))
    client.request(
        "DELETE", base + "/auth/me", headers=headers, json={"password": password}
    ).raise_for_status()
