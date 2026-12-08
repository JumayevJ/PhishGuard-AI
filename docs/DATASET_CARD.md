# Dataset card: PhiUSIIL

- **Creators:** Arvind Prasad and Shalini Chandra (2024).
- **Source:** [UCI dataset 967](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset).
- **License:** [Creative Commons Attribution 4.0](https://creativecommons.org/licenses/by/4.0/).
- **Original size:** 235,795 rows. UCI describes 134,850 legitimate and 100,945 phishing URLs.
- **Original labels:** 1 legitimate, 0 phishing. This repository inverts labels internally.
- **Input used:** URL strings only. No webpage content, titles, precomputed similarity scores or destination visits.
- **Provenance:** acquisition script records the download URL, timestamp and CSV checksum in `ml/datasets/phiusiil.provenance.json`; evaluated model metadata preserves that record.
- **Privacy:** raw data is excluded from Git. Treat dataset URLs as inert evidence, never browse them automatically.

The first experiment removes conflicting duplicates and missing/oversized entries, leaving 235,370 rows before selecting a stratified 30,000-row sample. Actual partition counts and skipped inputs are in `ml/reports/url/evaluation.json`.

This is a historical benchmark. Collection procedures can encode artifacts unrelated to future attacks. No trusted per-URL collection timestamp is used; chronological evaluation is pending. English-centric lexical rules and a small known-brand list are not representative of all languages or impersonation patterns. Domain grouping does not eliminate campaign overlap across unrelated domains.

No phishing email dataset is currently acquired. User-submitted emails are not automatically reused for training.
