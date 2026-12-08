"""Reproducible grouped URL/email experiments; never retrieves submitted destinations."""

import argparse
import hashlib
import importlib.metadata
import json
import pathlib
import sys
import time
from datetime import UTC, datetime

import joblib
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV, calibration_curve
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.frozen import FrozenEstimator
from sklearn.inspection import permutation_importance
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    ConfusionMatrixDisplay,
    PrecisionRecallDisplay,
    RocCurveDisplay,
    accuracy_score,
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from sklearn.naive_bayes import ComplementNB
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import LinearSVC

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
from app.ml.features import domain_group, url_features  # noqa: E402

SEED = 42


def grouped_partitions(labels, groups):
    indices = np.arange(len(labels))
    train, rest = next(
        GroupShuffleSplit(n_splits=1, test_size=0.4, random_state=SEED).split(
            indices, labels, groups
        )
    )
    validation_rel, tail_rel = next(
        GroupShuffleSplit(n_splits=1, test_size=0.625, random_state=SEED + 1).split(
            rest, labels[rest], groups[rest]
        )
    )
    validation, tail = rest[validation_rel], rest[tail_rel]
    calibration_rel, test_rel = next(
        GroupShuffleSplit(n_splits=1, test_size=0.6, random_state=SEED + 2).split(
            tail, labels[tail], groups[tail]
        )
    )
    parts = [train, validation, tail[calibration_rel], tail[test_rel]]
    for i, left in enumerate(parts):
        if len(set(labels[left])) != 2:
            raise ValueError("Each grouped partition needs both labels; provide more diverse data")
        for right in parts[i + 1 :]:
            if set(groups[left]) & set(groups[right]):
                raise ValueError("Group leakage detected")
    return parts


def evaluate(y, probability):
    prediction = probability >= 0.5
    tn, fp, fn, tp = confusion_matrix(y, prediction, labels=[0, 1]).ravel()
    return {
        "accuracy": float(accuracy_score(y, prediction)),
        "precision": float(precision_score(y, prediction, zero_division=0)),
        "recall": float(recall_score(y, prediction, zero_division=0)),
        "f1": float(f1_score(y, prediction, zero_division=0)),
        "roc_auc": float(roc_auc_score(y, probability)),
        "pr_auc": float(average_precision_score(y, probability)),
        "brier_score": float(brier_score_loss(y, probability)),
        "false_positive_rate": float(fp / (fp + tn)),
        "false_negative_rate": float(fn / (fn + tp)),
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--kind", choices=["url", "email"], default="url")
    parser.add_argument("--data", type=pathlib.Path, default=ROOT / "ml/datasets/phiusiil.csv")
    parser.add_argument(
        "--provenance",
        type=pathlib.Path,
        default=ROOT / "ml/datasets/phiusiil.provenance.json",
    )
    parser.add_argument(
        "--sample", type=int, default=30000, help="Maximum stratified rows; 0 uses all"
    )
    parser.add_argument("--output", type=pathlib.Path, default=ROOT / "ml/artifacts")
    parser.add_argument("--exclude-features", nargs="*", default=[])
    parser.add_argument("--report-dir", type=pathlib.Path)
    args = parser.parse_args()
    provenance = json.loads(args.provenance.read_text())
    if not provenance.get("license") or not provenance.get("source"):
        parser.error("Document dataset license and source before training")
    data = pd.read_csv(args.data)
    source_rows = len(data)
    if args.kind == "url":
        data = data[["URL", "label"]].rename(columns={"URL": "text"}).dropna()
        if not set(data.label.unique()) <= {0, 1}:
            raise ValueError("Invalid labels")
        data["label"] = 1 - data.label.astype(int)
    else:
        # Operator-supplied, licensed phishing email dataset: text,label,group required.
        if not {"text", "label", "group"} <= set(data.columns):
            raise ValueError("Email data requires text,label,group (campaign/source group) columns")
        data = data[["text", "label", "group"]].dropna()
        if not set(data.label.unique()) <= {0, 1}:
            raise ValueError("Email labels must be 0=legitimate, 1=phishing")
    data["text"] = data.text.astype(str).str.strip()
    data = data[data.text.str.len().between(1, 8192 if args.kind == "url" else 200000)]
    conflicts = data.groupby("text").label.nunique()
    data = data[~data.text.isin(conflicts[conflicts > 1].index)].drop_duplicates("text")
    deduplicated_rows = len(data)
    if args.sample and len(data) > args.sample:
        data, _ = train_test_split(
            data, train_size=args.sample, stratify=data.label, random_state=SEED
        )
    invalid = 0
    if args.kind == "url":
        records, groups, labels = [], [], []
        for row in data.itertuples():
            try:
                features = url_features(row.text)
                group = domain_group(row.text)
            except ValueError:
                invalid += 1
                continue
            records.append(features)
            groups.append(group)
            labels.append(row.label)
        features_frame = pd.DataFrame(records)
        features_frame = features_frame.drop(columns=args.exclude_features)
        feature_names = list(features_frame.columns)
        x = features_frame.to_numpy(dtype=float)
        y, groups_array = np.asarray(labels), np.asarray(groups)
        candidates = {
            "logistic_regression": make_pipeline(
                StandardScaler(),
                LogisticRegression(class_weight="balanced", max_iter=1000, random_state=SEED),
            ),
            "random_forest": RandomForestClassifier(
                n_estimators=120,
                max_depth=18,
                min_samples_leaf=3,
                class_weight="balanced",
                random_state=SEED,
                n_jobs=2,
            ),
            "hist_gradient_boosting": HistGradientBoostingClassifier(
                max_iter=120,
                max_leaf_nodes=15,
                l2_regularization=1,
                class_weight="balanced",
                random_state=SEED,
            ),
        }
    else:
        feature_names = []
        x = data.text.to_numpy()
        y = data.label.to_numpy(dtype=int)
        groups_array = data.group.astype(str).to_numpy()
        candidates = {
            "tfidf_logistic": make_pipeline(
                TfidfVectorizer(max_features=30000, ngram_range=(1, 2), min_df=2),
                LogisticRegression(class_weight="balanced", max_iter=1000, random_state=SEED),
            ),
            "tfidf_naive_bayes": make_pipeline(
                TfidfVectorizer(max_features=30000, min_df=2), ComplementNB()
            ),
            "tfidf_linear_svm": make_pipeline(
                TfidfVectorizer(max_features=30000, min_df=2),
                LinearSVC(class_weight="balanced", random_state=SEED),
            ),
        }
    train, validation, calibration, test = grouped_partitions(y, groups_array)
    comparison = {}
    for name, model in candidates.items():
        model.fit(x[train], y[train])
        predicted = model.predict(x[validation])
        comparison[name] = {
            "validation_f1": float(f1_score(y[validation], predicted)),
            "validation_recall": float(recall_score(y[validation], predicted)),
            "validation_precision": float(
                precision_score(y[validation], predicted, zero_division=0)
            ),
        }
        print(name, comparison[name], flush=True)
    selected = max(comparison, key=lambda name: comparison[name]["validation_f1"])
    model = CalibratedClassifierCV(FrozenEstimator(candidates[selected]), method="sigmoid")
    model.fit(x[calibration], y[calibration])
    start = time.perf_counter()
    probability = model.predict_proba(x[test])[:, 1]
    batch_ms = (time.perf_counter() - start) * 1000
    metrics = evaluate(y[test], probability)
    metrics["batch_inference_ms"] = batch_ms
    metrics["amortized_ms_per_sample"] = batch_ms / len(test)
    raw = candidates[selected]
    uncalibrated = (
        evaluate(y[test], raw.predict_proba(x[test])[:, 1])
        if hasattr(raw, "predict_proba")
        else None
    )
    args.output.mkdir(parents=True, exist_ok=True)
    artifact = args.output / f"{args.kind}.joblib"
    joblib.dump(model, artifact, compress=3)
    checksum = hashlib.sha256(artifact.read_bytes()).hexdigest()
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    metadata = {
        "schema_version": 1,
        "kind": args.kind,
        "version": f"{args.kind}-{stamp}-{checksum[:8]}",
        "algorithm": selected,
        "excluded_features": args.exclude_features,
        "sha256": checksum,
        "features": feature_names,
        "metrics": metrics,
        "dataset": provenance,
        "training_date": datetime.now(UTC).isoformat(),
        "seed": SEED,
        "rows": {
            "source": source_rows,
            "deduplicated": deduplicated_rows,
            "used": len(y),
            "invalid_skipped": invalid,
        },
        "split": {
            name: {
                "rows": len(part),
                "groups": len(set(groups_array[part])),
                "phishing": int(sum(y[part])),
            }
            for name, part in zip(
                ["train", "validation", "calibration", "test"],
                [train, validation, calibration, test],
                strict=True,
            )
        },
        "group_overlap": 0,
        "calibration": "sigmoid on disjoint calibration groups",
        "uncalibrated_test_metrics": uncalibrated,
        "validation_comparison": comparison,
        "dependencies": {
            name: importlib.metadata.version(name)
            for name in ["scikit-learn", "numpy", "pandas", "joblib", "tldextract"]
        },
    }
    if args.kind == "url":
        importance = permutation_importance(
            raw,
            x[validation],
            y[validation],
            scoring="f1",
            n_repeats=3,
            random_state=SEED,
            n_jobs=1,
        )
        metadata["validation_permutation_importance"] = dict(
            zip(feature_names, map(float, importance.importances_mean), strict=True)
        )
    (args.output / f"{args.kind}.json").write_text(json.dumps(metadata, indent=2))
    reports = args.report_dir or ROOT / "ml/reports" / args.kind
    reports.mkdir(parents=True, exist_ok=True)
    (reports / "evaluation.json").write_text(json.dumps(metadata, indent=2))
    pd.DataFrame(comparison).T.to_csv(reports / "comparison.csv")
    fig, axes = plt.subplots(1, 3, figsize=(15, 4), constrained_layout=True)
    ConfusionMatrixDisplay.from_predictions(
        y[test],
        probability >= 0.5,
        display_labels=["Legitimate", "Phishing"],
        ax=axes[0],
        colorbar=False,
    )
    RocCurveDisplay.from_predictions(y[test], probability, ax=axes[1])
    PrecisionRecallDisplay.from_predictions(y[test], probability, ax=axes[2])
    fig.savefig(reports / "evaluation.png", dpi=180)
    plt.close(fig)
    fraction, mean = calibration_curve(y[test], probability, n_bins=10)
    fig, ax = plt.subplots(figsize=(5, 4), constrained_layout=True)
    ax.plot(mean, fraction, "o-", label="Held-out model")
    ax.plot([0, 1], [0, 1], "--", label="Perfect calibration")
    ax.set(
        xlabel="Mean predicted probability",
        ylabel="Observed phishing fraction",
        title="Calibration on held-out groups",
    )
    ax.legend()
    fig.savefig(reports / "calibration.png", dpi=180)
    plt.close(fig)
    print(json.dumps({"selected": selected, "metrics": metrics, "group_overlap": 0}, indent=2))


if __name__ == "__main__":
    main()
