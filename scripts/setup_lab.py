"""Create ignored local credentials once. Never display their values."""

import os
import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAMES = (
    "DB_ADMIN_PASSWORD",
    "DB_APP_PASSWORD",
    "NORTH_PASSWORD",
    "SOUTH_PASSWORD",
    "TEST_DB_PASSWORD",
)


def initialize(path: Path) -> bool:
    body = "LAB_PORT=8080\n" + "".join(f"{name}={secrets.token_urlsafe(32)}\n" for name in NAMES)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return False
    with os.fdopen(fd, "w", encoding="ascii", newline="\n") as handle:
        handle.write(body)
    return True


if __name__ == "__main__":
    created = initialize(ROOT / ".env")
    print("Created .env for this lab." if created else "Preserved existing .env.")
