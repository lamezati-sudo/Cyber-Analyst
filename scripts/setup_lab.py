"""Create ignored local credentials once. Never display their values."""

import os
import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAMES = (
    "DB_ADMIN_PASSWORD",
    "DB_APP_PASSWORD",
    "DB_IMPORT_PASSWORD",
    "NORTH_PASSWORD",
    "SOUTH_PASSWORD",
    "TEST_DB_PASSWORD",
)


def initialize(path: Path) -> bool:
    body = "LAB_PORT=8080\n" + "".join(f"{name}={secrets.token_urlsafe(32)}\n" for name in NAMES)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        if path.is_symlink() or not path.is_file():
            raise RuntimeError("Use a regular local .env file") from None
        keys = {line.partition("=")[0].strip() for line in path.read_text().splitlines()}
        if "DB_IMPORT_PASSWORD" not in keys and set(NAMES) - {"DB_IMPORT_PASSWORD"} <= keys:
            with path.open("a", encoding="ascii") as existing:
                existing.write(f"\nDB_IMPORT_PASSWORD={secrets.token_urlsafe(32)}\n")
            return True
        return False
    with os.fdopen(fd, "w", encoding="ascii", newline="\n") as handle:
        handle.write(body)
    return True


if __name__ == "__main__":
    created = initialize(ROOT / ".env")
    print("Generated missing lab credentials." if created else "Preserved existing .env.")
