# Dataset handling

`python ml/training/acquire.py` downloads PhiUSIIL from UCI and records its SHA-256 and CC BY 4.0 provenance. Prasad and Chandra (2024) are the dataset creators. See [UCI dataset 967](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset).

Raw datasets are excluded from source control. The trainer recomputes lexical features from URL strings without contacting their destinations. UCI labels are inverted to 1=phishing, 0=legitimate.

For email training, supply a lawfully obtained CSV with `text,label,group` and a JSON provenance file with `source` and `license`. A group must identify related campaigns or source messages so near-duplicates do not cross partitions. Spam datasets are not automatically treated as phishing datasets. No email model is claimed until an appropriate corpus is supplied and evaluated.
