"""Check the restricted CLI and reader boundary in the disposable lab."""

from lab_cli import invoke


def main():
    rules = invoke("rules")
    assert set(rules["rules"]) == {
        "collection",
        "source_alert",
        "route_read",
        "exposure",
    }
    dataset = invoke("import", "d9c317e0afab22c1", "--examples")["dataset_id"]
    report = invoke("case", dataset, "--as-of", "2027-01-04T10:08:00Z", "--json")[0]
    queue = invoke("queue", dataset)
    assert report["reason"] == "approved_export" and queue["updates"] == 1
    case = queue["cases"][0]
    assert case["version"] == rules["version"] and case["priority"] == "high"
    assert case["approvals"][0]["ticket"] == "LAB-421" and case["disposition"] == "review_approval"
    invoke("queue", dataset, user="south", denied=True)
    print("Catalog, scoped export review and reader denial passed.")


if __name__ == "__main__":
    main()
