"""Load only the public fictional follow-up exercise in the local lab."""

import os
from getpass import getpass
from unittest.mock import patch

from lab_cli import ROOT, run_cli

CONTROL = "098ca9453c28edab"
EARLY = "2027-01-04T10:08:00Z"
LATE = "2027-01-04T10:09:00Z"


def load_control(password):
    with patch.dict(os.environ, LAB_BUNDLE_ROOT=str(ROOT / "fixtures/followup")):
        receipt = run_cli("north", password, "import", CONTROL)
    if (
        receipt["rejected"]
        or receipt["conflicting"]
        or receipt["accepted"] + receipt["duplicate"] != 6
    ):
        raise RuntimeError("Check the public follow-up fixture")
    return receipt["dataset_id"]


if __name__ == "__main__":
    password = getpass("Local north password: ")
    dataset = load_control(password)
    run_cli("north", password, "case", dataset, "--as-of", LATE, "--json")
    print(f"Search for {CONTROL} and open SDK attempt. Review 10:08 before 10:09 UTC.")
