"""Train a hostname classifier with disjoint domain groups and a frozen warning threshold."""

import hashlib
import json
import pathlib
import sys
from datetime import UTC, datetime
from importlib.metadata import version

import httpx
import joblib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.frozen import FrozenEstimator
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, roc_auc_score
from sklearn.pipeline import FeatureUnion, make_pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
from app.ml.features import domain_group, hostname_vectors, model_hostname  # noqa: E402
from train import grouped_partitions  # noqa: E402

DATA = ROOT / "ml/datasets"
OUTPUT = ROOT / ".tools/url-v2"
REPORT = ROOT / "ml/reports/url-v2"
SOURCE = "https://phish.co.za/latest/phishing-links-ACTIVE.txt"
MIN_WARNING_SCORE = 0.98
# Excluded from every partition. SANITY informed development; AUDIT was added
# before the final fit and evaluated after candidate/threshold selection.
SANITY = [
    "google.com",
    "github.com",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "paypal.com",
    "wikipedia.org",
    "openai.com",
    "example.com",
    "mozilla.org",
    "python.org",
    "stackoverflow.com",
    "bbc.com",
    "nytimes.com",
    "cloudflare.com",
    "ubuntu.com",
    "debian.org",
    "kernel.org",
    "w3.org",
    "ietf.org",
    "gnu.org",
    "khanacademy.org",
    "coursera.org",
    "mit.edu",
    "stanford.edu",
    "harvard.edu",
    "nasa.gov",
    "nih.gov",
    "gov.uk",
    "un.org",
    "who.int",
    "worldbank.org",
    "walmart.com",
    "ebay.com",
    "adobe.com",
    "zoom.us",
    "slack.com",
    "dropbox.com",
    "gitlab.com",
    "bitbucket.org",
]


AUDIT = [
    "netflix.com",
    "spotify.com",
    "linkedin.com",
    "instagram.com",
    "facebook.com",
    "reddit.com",
    "twitch.tv",
    "booking.com",
    "airbnb.com",
    "salesforce.com",
    "hubspot.com",
    "oracle.com",
    "ibm.com",
    "intel.com",
    "amd.com",
    "nvidia.com",
    "samsung.com",
    "sony.com",
    "cisco.com",
    "proton.me",
    "fastmail.com",
    "duckduckgo.com",
    "bing.com",
    "notion.so",
    "canva.com",
    "figma.com",
    "atlassian.com",
    "trello.com",
    "stripe.com",
    "shopify.com",
    "wise.com",
    "revolut.com",
    "chase.com",
    "bankofamerica.com",
    "capitalone.com",
    "nyu.edu",
    "ox.ac.uk",
    "europa.eu",
    "icann.org",
    "archive.org",
]


def metrics(y, p, threshold):
    tn, fp, fn, tp = confusion_matrix(y, p >= threshold, labels=[0, 1]).ravel()
    return {
        "rows": len(y),
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
        "false_positive_rate": float(fp / (fp + tn)) if fp + tn else None,
        "recall": float(tp / max(1, tp + fn)),
        "precision": float(tp / max(1, tp + fp)) if len(set(y)) == 2 else None,
        "roc_auc": float(roc_auc_score(y, p)) if len(set(y)) == 2 else None,
    }


def main():
    feed = DATA / "active-retraining.txt"
    provenance = DATA / "active-retraining.json"
    if not feed.exists():
        chunks, size = [], 0
        with httpx.stream("GET", SOURCE, timeout=90, follow_redirects=False) as response:
            response.raise_for_status()
            for chunk in response.iter_bytes():
                size += len(chunk)
                if size > 64 * 1024 * 1024:
                    raise ValueError("Feed exceeds size limit")
                chunks.append(chunk)
        raw = b"".join(chunks)
        feed.write_bytes(raw)
        provenance.write_text(
            json.dumps(
                {
                    "source": SOURCE,
                    "license": "MIT",
                    "retrieved_at": datetime.now(UTC).isoformat(),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                },
                indent=2,
            )
        )
    feed_provenance = json.loads(provenance.read_text())
    if hashlib.sha256(feed.read_bytes()).hexdigest() != feed_provenance["sha256"]:
        raise ValueError("Feed snapshot checksum mismatch")
    historical_provenance = json.loads((DATA / "phiusiil.provenance.json").read_text())
    if (
        hashlib.sha256((DATA / "phiusiil.csv").read_bytes()).hexdigest()
        != historical_provenance["csv_sha256"]
    ):
        raise ValueError("Historical dataset checksum mismatch")
    source = pd.read_csv(DATA / "phiusiil.csv", usecols=["URL", "label"])
    rows = []
    for url, label, origin in [
        *[(r.URL, 1 - int(r.label), "phiusiil") for r in source.itertuples()],
        *[(line, 1, "recent_feed") for line in feed.read_text(encoding="utf-8").splitlines()],
    ]:
        try:
            host, group = model_hostname(url), domain_group(url)
        except (ValueError, UnicodeError):
            continue
        if group not in SANITY + AUDIT:
            rows.append((host, group, label, origin))
    data = pd.DataFrame(rows, columns=["host", "group", "label", "source"])
    conflicts = data.groupby("group").label.nunique()
    conflict_groups = set(conflicts[conflicts > 1].index)
    data = data[~data.group.isin(conflict_groups)]
    # Prefer the current source for duplicate hosts. Each host has one vote.
    data = data.drop_duplicates("host", keep="last").reset_index(drop=True)
    x, y, groups = data.host.to_numpy(), data.label.to_numpy(), data.group.to_numpy()
    train, validation, calibration, test = grouped_partitions(y, groups)
    print("Partitions", [len(p) for p in (train, validation, calibration, test)], flush=True)
    candidates, comparisons = {}, {}
    for strength in [1.0, 4.0]:
        pipeline = make_pipeline(
            FeatureUnion(
                [
                    (
                        "characters",
                        TfidfVectorizer(
                            analyzer="char_wb",
                            ngram_range=(3, 5),
                            min_df=3,
                            max_features=80000,
                            sublinear_tf=True,
                        ),
                    ),
                    (
                        "structure",
                        make_pipeline(FunctionTransformer(hostname_vectors), StandardScaler()),
                    ),
                ]
            ),
            LogisticRegression(
                C=strength,
                solver="liblinear",
                max_iter=300,
                class_weight="balanced",
                random_state=42,
            ),
        )
        pipeline.fit(x[train], y[train])
        calibrated = CalibratedClassifierCV(FrozenEstimator(pipeline), method="sigmoid")
        calibrated.fit(x[calibration], y[calibration])
        p = calibrated.predict_proba(x[validation])[:, 1]
        # Set a conservative threshold using only validation negatives, never held-out tests.
        negatives = np.sort(p[y[validation] == 0])
        threshold = max(
            MIN_WARNING_SCORE, float(np.nextafter(negatives[int(0.999 * (len(negatives) - 1))], 1))
        )
        result = metrics(y[validation], p, threshold)
        comparisons[str(strength)] = {"threshold": threshold, **result}
        candidates[str(strength)] = calibrated
        print(strength, comparisons[str(strength)], flush=True)
    selected = max(comparisons, key=lambda k: comparisons[k]["recall"])
    model, threshold = candidates[selected], comparisons[selected]["threshold"]
    p = model.predict_proba(x[test])[:, 1]
    report = {
        "input": "normalized_hostname_v2",
        "selected_C": selected,
        "warning_threshold": threshold,
        "validation_comparison": comparisons,
        "test": metrics(y[test], p, threshold),
        "test_sources": {
            name: metrics(y[test][mask], p[mask], threshold)
            for name in ("phiusiil", "recent_feed")
            if (mask := data.iloc[test].source.to_numpy() == name).any()
        },
        "split": {
            name: {
                "rows": len(part),
                "groups": len(set(groups[part])),
                "phishing": int(y[part].sum()),
            }
            for name, part in zip(
                ("train", "validation", "calibration", "test"),
                (train, validation, calibration, test),
                strict=True,
            )
        },
        "conflicting_groups_excluded": len(conflict_groups),
        "group_overlap": 0,
        "feed": feed_provenance,
        "historical_source": historical_provenance,
        "dependencies": {
            name: version(name)
            for name in ("scikit-learn", "numpy", "scipy", "joblib", "tldextract", "pandas")
        },
        "dataset_sha256": hashlib.sha256(data.to_csv(index=False).encode()).hexdigest(),
    }
    sanity_p = model.predict_proba(np.array(SANITY))[:, 1]
    report["sanity"] = {
        "domains": len(SANITY),
        "false_warnings": int(sum(sanity_p >= threshold)),
        "scores": dict(zip(SANITY, map(float, sanity_p), strict=True)),
    }
    audit_p = model.predict_proba(np.array(AUDIT))[:, 1]
    report["additional_benign_audit"] = {
        "domains": len(AUDIT),
        "false_warnings": int(sum(audit_p >= threshold)),
        "scores": dict(zip(AUDIT, map(float, audit_p), strict=True)),
    }
    report["threshold_policy"] = {
        "minimum_score": MIN_WARNING_SCORE,
        "validation_negative_quantile": 0.999,
        "purpose": "Conservative high-risk warnings with abstention below the threshold",
    }
    report["promotable"] = bool(
        report["test"]["false_positive_rate"] <= 0.005
        and report["test_sources"]["recent_feed"]["recall"] >= 0.3
        and not report["sanity"]["false_warnings"]
        and not report["additional_benign_audit"]["false_warnings"]
    )
    OUTPUT.mkdir(parents=True, exist_ok=True)
    REPORT.mkdir(parents=True, exist_ok=True)
    artifact = OUTPUT / "url.joblib"
    joblib.dump(model, artifact, compress=3)
    digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
    metadata = {
        "schema_version": 1,
        "kind": "url",
        "input": "normalized_hostname_v2",
        "version": "url-v2-" + digest[:12],
        "algorithm": "hostname_char_tfidf_calibrated_logistic",
        "sha256": digest,
        "features": [],
        "warning_threshold": threshold,
        "verdict_enabled": report["promotable"],
        "metrics": report["test"],
        "dataset": {"sources": [report["historical_source"], report["feed"]]},
        "training_date": datetime.now(UTC).isoformat(),
        "evaluation": report,
    }
    (OUTPUT / "url.json").write_text(json.dumps(metadata, indent=2))
    (REPORT / "evaluation.json").write_text(json.dumps(report, indent=2))
    print(
        json.dumps({k: report[k] for k in ("test", "test_sources", "promotable")}, indent=2),
        flush=True,
    )


if __name__ == "__main__":
    main()
