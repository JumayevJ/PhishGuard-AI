"""Measure model loading and repeated inference separately; no network access."""

import concurrent.futures
import json
import math
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from app.core.config import settings  # noqa: E402
from app.ml.inference import load_model, predict  # noqa: E402


def main():
    settings().model_dir = ROOT / "ml/artifacts"
    load_model.cache_clear()
    start = time.perf_counter()
    loaded = load_model("url")
    cold = (time.perf_counter() - start) * 1000
    if loaded is None:
        raise SystemExit("Model missing")
    start = time.perf_counter()
    first = predict("url", "https://example.com/")
    first_prediction = (time.perf_counter() - start) * 1000
    if first["probability"] is None:
        raise SystemExit("First prediction failed")

    def measure(index):
        start = time.perf_counter()
        result = predict("url", f"https://example.com/research/{index}")
        return (time.perf_counter() - start) * 1000, result["probability"] is None

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(measure, range(24)))
    times = sorted(elapsed for elapsed, _ in results)
    print(
        json.dumps(
            {
                "cold_load_ms": cold,
                "first_prediction_ms": first_prediction,
                "model_version": loaded[1]["version"],
                "requests": 24,
                "concurrency": 4,
                "p50_ms": times[math.ceil(len(times) * 0.5) - 1],
                "p95_ms": times[math.ceil(len(times) * 0.95) - 1],
                "errors": sum(error for _, error in results),
                "scope": "In-process loading, first prediction, then warm predictions separately; no HTTP or database.",
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
