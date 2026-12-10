"""Create local configuration once without printing secrets."""

import pathlib
import secrets

root = pathlib.Path(__file__).resolve().parents[1]
target = root / ".env"
if target.exists():
    print(".env already exists; left unchanged")
    raise SystemExit(0)
content = (
    (root / ".env.example")
    .read_text()
    .replace("GENERATE_WITH_INIT_SCRIPT", secrets.token_urlsafe(48))
    .replace("GENERATE_DATABASE_PASSWORD", secrets.token_urlsafe(32))
)
try:
    with target.open("x") as config:
        config.write(content)
except FileExistsError:
    print(".env already exists; left unchanged")
else:
    print("Created .env with unique secrets. Do not commit it.")
