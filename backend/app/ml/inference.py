import hashlib
import json
import logging
from functools import lru_cache
from typing import Any

import joblib
import numpy as np

from app.core.config import settings
from app.ml.features import model_hostname, url_features

logger = logging.getLogger(__name__)


@lru_cache(maxsize=2)
def load_model(kind: str):
    # Both metadata and artifact must come from the operator-owned model directory.
    directory = settings().model_dir.resolve()
    metadata_path = directory / f"{kind}.json"
    artifact_path = directory / f"{kind}.joblib"
    if not metadata_path.exists() or not artifact_path.exists():
        return None
    metadata = json.loads(metadata_path.read_text())
    if metadata.get("sha256") != hashlib.sha256(artifact_path.read_bytes()).hexdigest():
        raise ValueError("Model checksum mismatch")
    if metadata.get("kind") != kind or metadata.get("schema_version") != 1:
        raise ValueError("Unsupported model metadata")
    return joblib.load(artifact_path), metadata


def predict(kind: str, value: str, *, features: dict[str, float] | None = None) -> dict:
    try:
        loaded = load_model(kind)
        if loaded is None:
            return {
                "probability": None,
                "version": None,
                "limitation": "No trained model installed; ML estimate unavailable.",
            }
        model, metadata = loaded
        data: Any
        hostname_model = kind == "url" and metadata.get("input") == "normalized_hostname_v2"
        if hostname_model:
            data = [model_hostname(value)]
        elif kind == "url":
            if features is None:
                features = url_features(value)
            data = [[features[name] for name in metadata["features"]]]
        else:
            data = [value]
        probability = float(model.predict_proba(data)[0][list(model.classes_).index(1)])
        if not np.isfinite(probability) or not 0 <= probability <= 1:
            raise ValueError("Invalid model output")
        threshold = None
        if hostname_model and metadata.get("verdict_enabled") is True:
            threshold = float(metadata["warning_threshold"])
            if not np.isfinite(threshold) or not 0.5 <= threshold <= 1:
                raise ValueError("Invalid model warning threshold")
        return {
            "probability": probability,
            "version": metadata["version"],
            "warning": threshold is not None and probability >= threshold,
            "threshold": threshold,
            "limitation": (
                "This model assesses hostname patterns only. It cannot inspect page content or detect malicious paths on a compromised legitimate host. A score below the warning threshold does not establish safety."
                if hostname_model
                else "Model probability is dataset-dependent; it is not a guarantee of real-world safety."
            ),
        }
    except Exception:
        logger.warning("model_inference_unavailable", extra={"kind": kind})
        return {
            "probability": None,
            "version": None,
            "limitation": "Model unavailable or failed validation; ML estimate unavailable.",
        }
