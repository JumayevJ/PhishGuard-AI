"""Run database migrations using the root configuration."""

import os
import pathlib
import sys

from dotenv import load_dotenv

root = pathlib.Path(__file__).resolve().parents[1]
load_dotenv(root / ".env")
os.chdir(root / "backend")
sys.path.insert(0, str(root / "backend"))
from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402

command.upgrade(Config("alembic.ini"), "head")
