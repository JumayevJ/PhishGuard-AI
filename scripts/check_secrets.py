"""Check publishable source for accidental credentials; complements Gitleaks in CI."""

import pathlib
import re
import subprocess

root = pathlib.Path(__file__).resolve().parents[1]
files = subprocess.check_output(
    ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
    cwd=root,
    text=True,
).splitlines()
patterns = [
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
    r"gh[pousr]_[A-Za-z0-9]{30,}",
    r"AKIA[0-9A-Z]{16}",
]
findings = []
for name in files:
    path = root / name
    if (
        not path.is_file()
        or path.suffix in {".png", ".joblib"}
        or name == "scripts/check_secrets.py"
    ):
        continue
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        continue
    if any(re.search(pattern, text) for pattern in patterns):
        findings.append(name)
    if name == ".env" or name.startswith((".venv/", ".tools/")):
        findings.append(name)
if findings:
    raise SystemExit("Review potential secrets in: " + ", ".join(findings))
print(f"Credential pattern check passed for {len(files)} publishable files.")
