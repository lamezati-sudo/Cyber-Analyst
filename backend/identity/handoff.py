"""Shared projection for offline replay, archived handoffs and the benchmark."""

from pathlib import Path

from .replay import assess, visible
from .sources import Event, Row, decode, instant, load

TIMES = tuple(f"2027-01-04T02:{minute}:00Z" for minute in (18, 23, 31, 35))


def inputs(root: Path, through: str) -> tuple[Row, list[Event]]:
    cutoff = instant(through)
    catalog = decode((root / "config/identity.json").read_bytes())
    events = load(root / "fixtures/identity", catalog, cutoff)
    catalog["pages"] = [p for p in catalog["pages"] if instant(p["received"]) <= cutoff]
    return catalog, visible(events, cutoff)


def history(events: list[Event], scope: Row, through: str) -> list[Row]:
    reports: list[Row] = []
    previous = None
    for cutoff in TIMES:
        if instant(cutoff) > instant(through):
            break
        report = assess(events, scope, instant(cutoff))
        current = report["account_at_issuance"]
        change = "initial"
        if previous:
            change = "unchanged"
            if previous["account"] and current["account"] != previous["account"]:
                change = "withdrawn"
            elif current["account"] != previous["account"]:
                change = (
                    "restored"
                    if any(
                        r["account_at_issuance"]["account"] == current["account"] for r in reports
                    )
                    else "supported"
                )
            elif current["status"] != previous["status"]:
                change = current["status"]
        report["revision"] = dict(
            number=len(reports) + 1,
            change=change,
            previous=reports[-1]["cutoff"] if reports else None,
        )
        reports.append(report)
        previous = current
    return reports


def render(reports: list[Row]) -> str:
    lines = ["# Cloud identity handoff · synthetic evidence", ""]
    for report in reports:
        rev = report["revision"]
        decision = report["account_at_issuance"]
        s3 = report["s3"]
        lines.extend(
            [
                f"## {report['cutoff'][:16].replace('T', ' ')} UTC · revision {rev['number']} · {rev['change']}",
                "",
                f"Account at issuance is **{decision['account'] or decision['status']}** ({decision['reason']}).",
                f"{s3['requests']} GetObject requests, {s3['distinct_successful_keys']} distinct successful keys, "
                f"{len(s3['denied'])} denied and {len(s3['unknown'])} unknown.",
                *[
                    f"Credential alias {alias} appears on {len(refs)} requests."
                    for alias, refs in s3["credential_groups"].items()
                ],
                "Successful requests: "
                + ", ".join(sorted(s3["success"], key=lambda ref: int(ref[1:]))),
                "Denied: " + ", ".join(s3["denied"]),
                "Shared sign-in address: "
                + ", ".join(e["ref"] for e in report["signins"] if e["shared_address"]),
            ]
        )
        for session in report["sessions"]:
            b = session["binding"]
            lines.append(
                f"{session['issuance']} links {len(session['objects'])} requests to a session issued at "
                f"{session['issued_at']} for subject {b.get('issuer', 'unknown')}/{b['subject'] or 'unknown'}. "
                "Historical bindings include "
                + (
                    ", ".join(
                        f"{m['ref']} ({m['account'] or 'unknown'})" for m in b.get("history", [])
                    )
                    or "no applicable record"
                )
                + "."
            )
            if b.get("superseded"):
                lines.append(
                    f"Issuer audit {', '.join(b['audits'])} confirms {', '.join(b['confirmed'])} and explicitly "
                    f"supersedes {', '.join(b['superseded'])} at issuance."
                )
            lines.append(
                "Role trust: "
                + session["trust"]["status"]
                + " "
                + ", ".join(session["trust"]["refs"])
            )
        policy = report["policy_by_request"]
        lines.extend(
            [
                "Bucket policy: "
                + ", ".join(
                    sorted({p["status"] + " " + " ".join(p["refs"]) for p in policy.values()})
                ),
                "Policy history is partial. Effective permissions remain unknown.",
                decision["next_check"],
                "",
            ]
        )
    lines.append("The operator, exact sign-in, endpoint and completed delivery remain unknown.")
    return (
        "\n".join(("- " + line if line and not line.startswith("#") else line) for line in lines)
        + "\n"
    )
