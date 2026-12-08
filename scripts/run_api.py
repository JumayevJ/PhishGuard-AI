"""Start the development API with root .env configuration."""

import os
import pathlib
import sys

from dotenv import load_dotenv

root = pathlib.Path(__file__).resolve().parents[1]
load_dotenv(root / ".env")
os.environ.setdefault("PUBLIC_ORIGIN", "http://localhost:5173")
os.chdir(root / "backend")
sys.path.insert(0, str(root / "backend"))
import uvicorn  # noqa: E402

if __name__ == "__main__":
    uvicorn.run(
        "app.main:app",
        host="127.0.0.1",
        port=8000,
        access_log=False,
        proxy_headers=False,
    )
