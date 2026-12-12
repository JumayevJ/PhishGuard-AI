# URL hostname model v2

## Use and warning policy

Defensive triage without visiting submitted URLs. The bundled classifier can raise HIGH RISK when its score reaches 0.98. Scores are dataset-dependent, not real-world risk probabilities. Below the threshold the model abstains; a low score does not certify safety. Exact matches in a current local reputation feed still raise LIKELY PHISHING. Rule scores remain separate and explainable.

The previous lexical classifier depended strongly on HTTPS and URL formatting and flagged ordinary homepages. It is retired. Its historical experiment remains in `ml/reports/url/` and must not be presented as the deployed model's performance.

## Training and data

On December 12, 2026, hostname character TF-IDF (3–5 grams) and nine structural features were fitted with logistic regression. C=1 was selected over C=4 by validation recall at the conservative warning threshold. A separate calibration partition fits sigmoid calibration. Seed 42; dependencies and source checksums are recorded in [evaluation.json](../ml/reports/url-v2/evaluation.json).

Sources are PhiUSIIL by Arvind Prasad and Shalini Chandra (2024), [UCI dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), and the [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) active URL snapshot, under [MIT](PHISHING_DATABASE_LICENSE.txt). Only strings from these datasets are used; no destination is contacted. The bundled derived model is distributed under CC BY 4.0 with these attributions; application code remains MIT.

Hosts are deduplicated. All 117 registrable-domain groups with conflicting labels are excluded. Domain grouping uses the bundled Public Suffix List, including private suffixes. Train / validation / calibration / test contain 152,537 / 41,231 / 24,868 / 38,157 hosts, with no overlapping domain groups. Schemes, root slashes, paths and query strings are excluded from model input; one leading `www.` is normalized away. Deceptive extra hostname labels remain.

## Measured results at the frozen 0.98 threshold

| Held-out measure | Result |
| --- | ---: |
| Legitimate hosts incorrectly warned | 10 / 20,196 (0.0495%) |
| All phishing hosts detected | 10,537 / 17,961 (58.67%) |
| Current-feed held-out phishing hosts detected | 4,338 / 5,679 (76.39%) |
| Precision on the mixed test corpus | 99.905% |
| ROC-AUC on the mixed test corpus | 0.93861 |

Confusion matrix, actual legitimate/phishing by below/above threshold: `[[20186, 10], [7424, 10537]]`. Below-threshold predictions are abstentions in the application, not declarations of safety. The current-feed subset contains only phishing labels, so precision and false-positive rate are undefined there.

Forty common domains used during development and forty additional common domains excluded before the final fit each had zero warnings. The first forty informed feature/threshold development; they are regression examples, not an independent accuracy benchmark. The additional forty were evaluated after final selection, but are a small convenience sample. All eighty are excluded from every partition. Earlier candidate results informed development; this is not a blind evaluation.

## Limits

The feed test is a domain-held-out subset of one current snapshot, not a future temporal test or an independent external corpus. Campaign similarity, selection bias and noisy provider labels remain possible. The historical legitimate corpus does not represent the whole contemporary web. A 0.0495% benchmark false-positive rate is not a production guarantee. No claim of detecting every new phishing URL is made: 1,341 current-feed test hosts were missed by the model alone.

Hostname-only inference cannot see page content, redirect destinations or malicious paths on compromised legitimate hosts. Exact-URL reputation helps for known listed paths but also misses new threats and variants. No trusted-domain allowlist bypasses other checks. Email content remains rule-based; embedded URL checks can use this model. No multilingual or adversarial robustness claim is made.

## Reproduce and deploy

Install the pinned Python dependencies, then run:

```bash
python ml/training/acquire.py
python ml/training/retrain_url.py
```

Candidates go to `.tools/url-v2/`, evaluation to `ml/reports/url-v2/`. The first run downloads the fixed provider feed URL; later runs verify the saved snapshot checksum. A later snapshot changes the dataset and results. Retain the exact local input files and their provenance for repeatability; raw URLs are not in Git. Review metrics before replacing the bundled `url.joblib` and `url.json` together. The script does not automatically install a candidate. Rebuild backend images after replacement. Artifact deserialization is restricted to operator-owned files with matching checksums; checksums alone do not authenticate third-party files. Never install an untrusted joblib file.

The bundled model is available on a fresh checkout. Missing, corrupt or invalid models yield a disclosed fallback. Version and threshold are visible in results.
