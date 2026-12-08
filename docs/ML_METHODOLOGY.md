# Machine learning methodology

## Signal separation

The heuristic score is `min(100, sum(triggered rule weights))`. Thresholds are <30 low risk, 30–59 suspicious, 60–79 high risk, and 80–100 likely phishing. These thresholds are a transparent product rule, not statistically validated risk probabilities. An optional classifier estimates the phishing label independently; it does not silently change the heuristic score.

## URL pipeline

1. Acquire PhiUSIIL from the fixed UCI endpoint, record source/license, retrieval time and CSV SHA-256. Original labels are 0=phishing and 1=legitimate; invert them to internal 1=phishing.
2. Drop missing/empty/oversized rows, remove conflicting exact-URL labels, and deduplicate URL strings before sampling.
3. Optionally take a deterministic stratified sample (`--sample 30000`, seed 42). Recompute lexical features from the URL only. Ignore all dataset webpage-content and precomputed target-related features.
4. Group by registrable domain using tldextract's bundled Public Suffix List, including private suffixes. Do not fetch suffix updates during analysis. Partition groups into approximately 60% training, 15% model selection, 10% calibration and 15% final test. Group sizes cause row percentages to vary.
5. Train standardized balanced Logistic Regression, balanced Random Forest, and balanced Histogram Gradient Boosting. Select by validation F1. Hyperparameters are fixed and recorded in source; broad hyperparameter search is not claimed.
6. Fit sigmoid probability calibration on a separate group-disjoint partition using a frozen selected estimator. Evaluate once on the test partition. Report calibration and uncalibrated Brier scores without claiming calibration necessarily improves results.
7. Save metrics, split counts, confusion matrix, ROC/PR figures, calibration plot, dependency versions, metadata and trusted Joblib artifact. Validation permutation importance, when generated, describes global feature relevance; it is not a per-message causal explanation.

`--exclude-features` supports ablations with identical deterministic partitions; use separate output/report directories to preserve experiments. A temporal holdout requires trustworthy collection timestamps, which this acquisition does not supply. No temporal generalization result is claimed.

## Email pipeline

Requires an independently licensed, appropriately consented phishing dataset with `text,label,group`. Labels must represent phishing rather than generic spam. Groups must identify related campaigns/sources. The pipeline compares TF-IDF Logistic Regression, Complement Naive Bayes and Linear SVM, selects on disjoint validation groups and calibrates the selected classifier on separate groups. TF-IDF vocabulary is fitted only on training data.

No email corpus is bundled or evaluated in this release. No multilingual model performance is claimed. Exact-text deduplication cannot by itself remove near-duplicates; dataset curation must provide suitable grouping.

## Lifecycle and limitations

Only operator-owned local artifacts load, after metadata/schema/checksum validation. Missing or failing artifacts produce an explicit heuristic-only result. No public retraining, Pickle upload or artifact installation endpoint exists. Protect both artifact and metadata; a checksum is not a signature.

Very high within-dataset results can reflect collection artifacts, scheme imbalance, sampling bias or an easy benchmark. Group separation reduces related-domain leakage but does not establish temporal, cross-corpus or live-web generalization. Review scheme-only behavior and ablation results before deployment. Use human review for consequential decisions.
