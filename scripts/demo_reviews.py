"""Load the six synthetic examples for the browser walkthrough."""

from getpass import getpass

from lab_cli import run_cli


def load_demo(password: str) -> None:
    starters = ("afa2e416834b5d60", "569fc6a88dab3247")
    for key in (
        *starters,
        "862911cb15bcbf20",
        "e8c4513e19be057f",
        "37dfc29a45d1e806",
        "b5e1304f0d93c671",
    ):
        receipt = run_cli(
            "north", password, "import", key, *([] if key in starters else ["--examples"])
        )
        dataset = receipt["dataset_id"]
        if key == "b5e1304f0d93c671":
            run_cli("north", password, "case", dataset, "--as-of", "2027-01-04T10:08:00Z", "--json")
        report = run_cli(
            "north", password, "case", dataset, "--as-of", "2027-01-04T10:09:00Z", "--json"
        )[0]
        print(key, report["reason"], report["analysis_id"])


if __name__ == "__main__":
    load_demo(getpass("Local north password: "))
