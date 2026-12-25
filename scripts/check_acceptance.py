"""Check M5 coverage and evidence references without requiring a private source document."""

import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "docs/acceptance/full-mvp.md"
PIN = "82cee9a83278933609bb9c544492fd9b36416540"
# SHA-256 of the ordered requirement texts, LF separated with no trailing newline.
REQUIREMENTS = "ca0bd6e5a0d5b94acfd296d9ebb190527808cf0f253988414cfbd4b4925e19f0"
GROUPS = {"ING": 7, "COR": 6, "INV": 6, "DET": 7, "SEC": 6}


def verify(text: str) -> None:
    if (
        f"[candidate]: https://github.com/lamezati-sudo/Cyber-Analyst/commit/{PIN}"
        not in text.splitlines()
    ):
        raise ValueError("Wrong candidate")
    rows = [
        [cell.strip() for cell in line.strip("|").split("|")]
        for line in text.splitlines()
        if line.startswith("| ") and not line.startswith("| ID |")
    ]
    ids = [f"{prefix}-{n:02}" for prefix, total in GROUPS.items() for n in range(1, total + 1)]
    if [row[0] for row in rows] != ids:
        raise ValueError("Unexpected, missing or out-of-order checks")
    requirements = []
    for row in rows:
        if len(row) != 7 or not all(row):
            raise ValueError("Incomplete acceptance record")
        key, requirement, procedure, artifacts, commit, result, limit = row
        if commit != f"[{PIN[:7]}][candidate]" or result != "PASS":
            raise ValueError(f"{key} is open or pinned to a different candidate")
        requirements.append(requirement)
        links = re.findall(r"\]\(([^)]+)\)", artifacts)
        if not links:
            raise ValueError(f"Missing evidence for {key}")
        paths = [(REPORT.parent / url).resolve() for url in links]
        if any(not p.is_relative_to(ROOT) or not p.is_file() for p in paths):
            raise ValueError(f"Broken artifact path for {key}")
        for test in re.findall(r"`(test_\w+)`", procedure):
            if not any(
                f"def {test}(" in p.read_text(encoding="utf8") for p in paths if p.suffix == ".py"
            ):
                raise ValueError(f"Missing test for {key}")
    if hashlib.sha256("\n".join(requirements).encode()).hexdigest() != REQUIREMENTS:
        raise ValueError("Original requirement text differs")
    data = json.loads((REPORT.parent / "lab-evidence.json").read_bytes())
    if (
        data["verified_pairs"] != 48
        or data["browser"]["events"] != 49
        or not data["browser"]["handoff"]
    ):
        raise ValueError("Incomplete acceptance evidence")


if __name__ == "__main__":
    verify(REPORT.read_text(encoding="utf8"))
    print(f"32 acceptance records verified at {PIN}. Run the stack job to exercise the lab.")
