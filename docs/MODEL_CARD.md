# Model card: URL baseline

## Intended use

Research and defensive triage of URL strings. The model estimates the phishing label learned from a historical benchmark. It must not automatically block accounts, authorize payments or certify a destination as safe. Human review remains necessary.

## Training

Histogram Gradient Boosting selected over Logistic Regression and Random Forest using validation F1. Sigmoid calibration uses a separate set of domain groups. Seed 42; pinned dependency versions and exact artifact checksum are recorded in [evaluation metadata](../ml/reports/url/evaluation.json).

The experiment uses 30,000 stratified URLs from 235,370 cleaned/deduplicated PhiUSIIL rows. Partitions contain 18,296 training, 4,454 validation, 2,894 calibration and 4,356 test samples. No registrable-domain group overlaps the partitions. Grouping includes the bundled Public Suffix List's private suffixes.

## Actual held-out results

| Metric | Full lexical model | Without HTTPS feature |
| --- | ---: | ---: |
| Accuracy | 0.994949 | 0.990817 |
| Precision | 0.999444 | 0.992798 |
| Recall | 0.988455 | 0.985157 |
| F1 | 0.993919 | 0.988962 |
| ROC-AUC | 0.996868 | 0.997297 |
| PR-AUC | 0.997503 | 0.997496 |
| Brier score | 0.004484 | 0.007938 |
| False positive rate | 0.000394 | 0.005124 |
| False negative rate | 0.011545 | 0.014843 |

Confusion matrix for the full model (rows actual legitimate/phishing, columns predicted legitimate/phishing): `[[2536, 1], [21, 1798]]`.

Calibration did not improve this test split: the uncalibrated Brier score was 0.004480 versus 0.004484 after sigmoid calibration. Probability reliability outside this dataset is unestablished. Scores must not be interpreted as guaranteed real-world risk percentages.

## Explainability and limitations

Validation permutation importance (mean F1 drop over three shuffles) is largest for HTTPS (~0.299), path length (~0.151) and subdomain count (~0.067). This strong dependence is a warning about collection artifacts and distribution shift. The no-HTTPS experiment retains high performance but still relies strongly on URL/host/path length. Neither experiment proves generalization to contemporary campaigns.

No chronological or external-corpus evaluation, multilingual evaluation, adversarial robustness certification or email-model result is claimed. Domain-grouping cannot eliminate all campaign similarity. Global importance is associative and is not a causal explanation for an individual scan.

## Deployment

December 11 manual checks exposed severe sensitivity to ordinary URL formatting. For example, the model scored several well-known HTTPS homepages with a trailing slash above 99% phishing. Treat this classifier as experimental. It is excluded from the overall warning policy. Current exact matches from Phishing.Database and lexical rules drive that policy. External-corpus evaluation and retraining are required before promoting model predictions into verdicts.

The repository contains experiment metadata and figures, not a preloaded binary model. Run the acquisition/training commands locally and protect `ml/artifacts/url.joblib` plus `url.json` together. Inference verifies the checksum, metadata schema and output range. Missing or invalid artifacts yield disclosed heuristic-only scans. Register the metadata through the operator CLI and restart application workers after replacement.
