"""P14 uses the unchanged cloud engine at the P03 cutoff."""

from pathlib import Path

from backend.endpoint.handoff import render
from backend.endpoint.replay import TIMES, investigate
from backend.identity.handoff import inputs
from backend.identity.replay import assess
from backend.identity.sources import instant


def check():
    root = Path(__file__).resolve().parents[2]
    cutoff = TIMES[1]
    catalog, events = inputs(root, cutoff)
    baseline = assess(events, catalog["scope"], instant(cutoff))
    result = investigate(root, cutoff)
    local = result["local"]
    claim = result["cloud"]["account_at_issuance"]
    if result["cloud"] != baseline or claim["account"] != "Ben" or claim["status"] != "supported":
        raise ValueError("Endpoint evidence changed the independent account decision")
    impact = baseline["s3"]
    if (impact["requests"], impact["distinct_successful_keys"], len(impact["denied"])) != (
        28,
        24,
        4,
    ):
        raise ValueError("Cloud observations changed")
    (lead,) = local["links"]
    if (
        local["corroborated_flows"] != 1
        or local["endpoint_connections"] != 1
        or local["observed_connections"] != 2
        or lead["status"] != "corroborated"
        or lead["binding"]["owner"] != "Asha"
        or not lead["dns_context"]
        or not result["relationship"]["shared_signin_address"]
        or result["relationship"]["status"] != "unresolved"
        or local["independent_alerts"]
    ):
        raise ValueError("Expected one independently corroborated local flow")
    for field in ("operator", "endpoint", "exact_signin", "delivery"):
        if baseline[field] != "unknown":
            raise ValueError("Unsupported human, device or delivery assertion")
    if render(result).encode() != (root / "docs/evaluation/endpoint-handoff.md").read_bytes():
        raise ValueError("Published endpoint handoff differs")
    print(
        "P14 PASS | one corroborated flow | separate cloud account Ben | 24 keys | 4 denied | operator unknown"
    )


if __name__ == "__main__":
    check()
