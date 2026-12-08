# Explainable Machine Learning for Phishing Detection Using URL-Based and Email-Based Security Features

## Abstract

This implementation evaluates three lexical URL classifiers on a 30,000-row stratified sample of the licensed PhiUSIIL corpus. Registrable domains are separated across training, model selection, calibration and final evaluation. Histogram Gradient Boosting achieved held-out F1 0.993919 on 4,356 test URLs. An HTTPS-feature ablation achieved F1 0.988962. These are within-dataset measurements, not deployment accuracy claims. Email classification infrastructure exists, but no email experiment has been completed.

## Introduction and research problem

URLs and messages can exploit misleading domain structures and social engineering. A useful defensive system must combine reproducible classification with understandable evidence while avoiding unsafe destination visits. The research question is whether offline lexical features remain useful under domain separation and how much their apparent performance depends on dataset artifacts.

## Related work and source

Prasad and Chandra's PhiUSIIL work provides the dataset used here. This experiment does not reproduce their complete feature set or method; it ignores webpage-derived columns and recomputes a smaller offline feature set. The UCI record documents authors, original label meanings and CC BY 4.0 licensing. Scikit-learn provides the classification, calibration and evaluation implementations. No other paper results are asserted or compared numerically.

## Dataset and experimental setup

The source contains 235,795 rows. Cleaning and exact-string deduplication leave 235,370 before stratified sampling. Seed 42 selects 30,000 URLs. The training/validation/calibration/test partitions contain 18,296 / 4,454 / 2,894 / 4,356 rows and 16,074 / 4,018 / 2,679 / 4,020 distinct domain groups. Group overlap is zero. The test set has 2,537 legitimate and 1,819 phishing URLs.

Features include URL/hostname/path lengths, subdomains, character ratios, IP hostname, unusual port, encoding, punycode, user information, keywords, brand references, query structure, hyphens, entropy and HTTPS scheme. Domain extraction uses a bundled suffix snapshot without network updates. Fixed hyperparameters are in `ml/training/train.py`; broad tuning is not claimed.

## Model selection results

| Algorithm | Validation F1 | Validation recall | Validation precision |
| --- | ---: | ---: | ---: |
| Logistic Regression | 0.993165 | 0.987454 | 0.998942 |
| Random Forest | 0.995546 | 0.993204 | 0.997899 |
| Histogram Gradient Boosting | 0.995807 | 0.993204 | 0.998424 |

Selection uses validation F1 only. The selected estimator is frozen before sigmoid calibration on the separate calibration partition. The final test partition is not used for fitting, feature vocabulary or model selection.

## Final evaluation and ablation

| Metric | Full features | HTTPS removed |
| --- | ---: | ---: |
| Accuracy | 0.994949 | 0.990817 |
| Precision | 0.999444 | 0.992798 |
| Recall | 0.988455 | 0.985157 |
| F1 | 0.993919 | 0.988962 |
| ROC-AUC | 0.996868 | 0.997297 |
| PR-AUC | 0.997503 | 0.997496 |
| Brier score | 0.004484 | 0.007938 |

The full model has 1 false positive and 21 false negatives. Removing HTTPS produces 13 false positives and 27 false negatives on identical partitions. Calibration slightly worsens Brier score on the full model, from 0.004480 to 0.004484. Reporting calibration does not imply that probabilities are reliable on unseen distributions.

![Held-out confusion matrix, ROC and precision-recall curves](../ml/reports/url/evaluation.png)

![Held-out probability calibration](../ml/reports/url/calibration.png)

## Discussion

The very high performance requires caution. Validation permutation importance identifies HTTPS as the strongest feature (mean F1 decrease ~0.299), followed by path length (~0.151) and subdomain count (~0.067). This suggests substantial dependence on data collection patterns. Without HTTPS, URL length and hostname length become dominant. A small within-dataset ablation does not eliminate source bias.

The runtime presents model probability separately from deterministic rule scores. Rule explanations are human-readable, while permutation importance is global and associative. A hybrid fusion rule has not been validated and is not presented as an experimental improvement.

## Reproduction

```bash
python ml/training/acquire.py
python ml/training/train.py --sample 30000
python ml/training/train.py --sample 30000 --exclude-features https --output .tools/ablation --report-dir ml/reports/url-no-https
```

Checksums, provenance, versions, split counts, actual inference batch timing and metrics are in the JSON files under `ml/reports`. Batch-amortized latency is not equivalent to per-request API latency; the separate local HTTP benchmark includes authentication checks, inference and persistence.

## Limitations and future work

Completed: URL baseline comparison, domain-separated evaluation, sigmoid calibration assessment, global permutation importance and HTTPS ablation.

Pending: licensed phishing-email experiments, chronological and external-corpus evaluation, near-duplicate/campaign analysis beyond domains, systematic hyperparameter tuning, rule-only versus model-only benchmark, validated hybrid fusion, drift monitoring, multilingual evaluation, broader brand lists and independent penetration testing. No timestamps suitable for temporal splitting were used. No email performance figures or fabricated citations are included.

## References

1. Prasad, A. and Chandra, S. (2024). *PhiUSIIL Phishing URL (Website)*. [UCI dataset record](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset), [associated paper DOI](https://doi.org/10.1016/j.cose.2023.103545).
2. Scikit-learn documentation: [probability calibration](https://scikit-learn.org/stable/modules/calibration.html), [grouped validation](https://scikit-learn.org/stable/modules/cross_validation.html), [permutation importance](https://scikit-learn.org/stable/modules/permutation_importance.html).
