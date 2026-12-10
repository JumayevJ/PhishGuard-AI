import shutil
import subprocess
import sys
from pathlib import Path


def test_environment_setup_can_be_rerun(tmp_path):
    root = Path(__file__).resolve().parents[2]
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    script = shutil.copy(root / "scripts/init_env.py", scripts)
    shutil.copy(root / ".env.example", tmp_path)
    subprocess.run([sys.executable, script], check=True)
    original = (tmp_path / ".env").read_bytes()
    subprocess.run([sys.executable, script], check=True)
    assert (tmp_path / ".env").read_bytes() == original
