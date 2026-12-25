"""Load the four synthetic examples for the browser walkthrough."""

from getpass import getpass

from lab_cli import run_cli


def load_demo(password: str) -> None:
    for key in ("862911cb15bcbf20", "e8c4513e19be057f", "37dfc29a45d1e806", "b5e1304f0d93c671"):
        receipt = run_cli("north", password, "import", key, "--examples")
        dataset = receipt["dataset_id"]
        report = run_cli(
            "north", password, "case", dataset, "--as-of", "2027-01-04T10:09:00Z", "--json"
        )[0]
        print(key, report["reason"], report["analysis_id"])


if __name__ == "__main__":
    load_demo(getpass("Local north password: "))
