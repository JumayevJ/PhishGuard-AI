"""Acquire the licensed UCI PhiUSIIL dataset from a fixed repository endpoint."""

import hashlib
import json
import pathlib
import urllib.request
import zipfile
from datetime import UTC, datetime

ROOT = pathlib.Path(__file__).resolve().parents[2]
SOURCE = "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip"


def main():
    directory = ROOT / "ml/datasets"
    directory.mkdir(parents=True, exist_ok=True)
    archive_path = directory / "phiusiil.zip"
    if not archive_path.exists():
        with (
            urllib.request.urlopen(SOURCE, timeout=90) as source,
            archive_path.open("wb") as output,
        ):
            size = 0
            while chunk := source.read(1024 * 1024):
                size += len(chunk)
                if size > 100_000_000:
                    raise ValueError("Dataset archive exceeds expected size")
                output.write(chunk)
    with zipfile.ZipFile(archive_path) as archive:
        names = [name for name in archive.namelist() if name.endswith(".csv")]
        if len(names) != 1 or archive.getinfo(names[0]).file_size > 150_000_000:
            raise ValueError("Unexpected dataset archive")
        raw = archive.read(names[0])
    (directory / "phiusiil.csv").write_bytes(raw)
    metadata = {
        "name": "PhiUSIIL Phishing URL (Website)",
        "authors": "Arvind Prasad and Shalini Chandra",
        "year": 2024,
        "source": SOURCE,
        "landing_page": "https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset",
        "license": "CC BY 4.0",
        "license_url": "https://creativecommons.org/licenses/by/4.0/",
        "retrieved_at": datetime.now(UTC).isoformat(),
        "csv_sha256": hashlib.sha256(raw).hexdigest(),
        "label_mapping": {"original_0": "phishing (1)", "original_1": "legitimate (0)"},
    }
    (directory / "phiusiil.provenance.json").write_text(json.dumps(metadata, indent=2))
    print(f"Dataset acquired: {len(raw):,} bytes; provenance and checksum recorded.")


if __name__ == "__main__":
    main()
