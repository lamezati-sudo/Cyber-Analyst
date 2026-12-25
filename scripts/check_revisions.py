"""Grade W6 on the host, including the actual importer role's replay and handoff."""

import argparse
import json

from lab_cli import ROOT, invoke

REPORT = ROOT / "docs/evaluation/revisions.txt"
BUNDLE = "b5e1304f0d93c671"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    expected = json.loads((ROOT / "benchmarks/web/expected/W06.json").read_bytes())
    dataset = invoke("import", BUNDLE, "--examples")["dataset_id"]
    before = invoke("case", dataset, "--as-of", "2027-01-04T10:08:00Z", "--json")[0]
    assert before["reason"] == "matched_success" and before["counts"]["linked_reads"] == 1
    first = before["analysis_id"]
    note = invoke("note", dataset, first, note="Review the authorization decision.")
    handoff = invoke("handoff", dataset, first)
    assert note["id"] in {r["id"] for r in handoff["content"]["notes"]}
    latest = invoke("case", dataset, "--as-of", "2027-01-04T10:09:00Z", "--json")[0]
    last = latest["analysis_id"]
    assert latest["reason"] == expected["reason"]
    assert expected["next_record"] == latest["next_record"]
    assert set(expected["required"]) <= latest["claims"].keys()
    assert not set(expected["forbidden"]).intersection(latest["claims"])
    assert latest["counts"]["successful_reads"] == 1 and latest["counts"]["linked_reads"] == 0
    gateways = [r for r in latest["evidence"] if r["source"] == "gateway"]
    assert len(gateways) == 2 and len({r["mapping"]["interaction_id"] for r in gateways}) == 2
    assert len({r["mapping"]["edge_id"] for r in gateways}) == 1
    delta = invoke("diff", dataset, first, last)["claims"]
    assert [r["before"]["kind"] for r in delta["removed"]] == ["web_read_linked"]
    assert [r["after"]["kind"] for r in delta["added"]] == ["conflict_visible"]
    assert delta["removed"][0]["after"]["conflicts"] == sorted(r["ref"] for r in gateways)
    assert not delta["changed"]
    unchanged = sorted(r["before"]["kind"] for r in delta["unchanged"])
    assert "cloud_read" in unchanged
    catalog = invoke("history", dataset)
    assert len(catalog["snapshots"]) == 6
    saved = invoke("replay", dataset, first)
    assert saved["report"] == before
    assert (
        next(r for r in saved["records"] if r["id"] == handoff["id"])["content"]
        == handoff["content"]
    )
    assert invoke("rerun", dataset, last)["report"] == latest
    invoke("replay", dataset, first, user="south", denied=True)
    assert invoke("history", dataset) == catalog
    lines = [
        "Cyber-Analyst  /  W6  /  Synthetic evidence on 2027-01-04 UTC",
        "Run python scripts/check_revisions.py in the disposable Compose project.",
        "",
        "Time      Reason                Decision",
    ]
    for item in catalog["snapshots"]:
        lines.append(f"{item['as_of'][11:19]}  {item['reason']:<20}  {item['decision']}")
    lines.extend(["", "Conflicting gateway observations"])
    for item in gateways:
        mapping = item["mapping"]
        lines.append(
            f"{item['ref']}  edge {mapping['edge_id']}  interaction {mapping['interaction_id']}"
        )
    lines.extend(
        [
            "",
            "10:08 to 10:09",
            "Added      " + delta["added"][0]["after"]["kind"],
            "Removed    " + delta["removed"][0]["before"]["kind"],
            "Unchanged  " + ", ".join(unchanged),
            f"Successful S3 reads  {before['counts']['successful_reads']} -> {latest['counts']['successful_reads']}",
            f"Linked web reads     {before['counts']['linked_reads']} -> {latest['counts']['linked_reads']}",
            f"Claim revisions after an identical rerun  {catalog['revision_count']} -> {catalog['revision_count']}",
            "The saved 10:08 report, note and handoff matched. Cross-workspace replay was denied.",
            latest["next_record"],
        ]
    )
    output = "\n".join(lines) + "\n"
    if args.record:
        REPORT.write_text(output, encoding="utf-8", newline="\n")
    else:
        assert REPORT.read_text(encoding="utf-8") == output
    print(output)


if __name__ == "__main__":
    main()
