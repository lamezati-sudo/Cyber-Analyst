"""Independent expectations for the first nine historical identity controls."""

from backend.identity.replay import assess
from backend.identity.sources import canonical, digest, instant, parse

from .generate import build, encode, feeds, issuance, mapping, time

EXPECTED = [
    ("unresolved", None, "missing_issuance"),
    ("unresolved", None, "missing_issuance"),
    ("supported", "Ben", "historical_binding"),
    ("conflicted", None, "conflicting_history"),
    ("supported", "Ben", "issuer_resolution"),
    ("supported", "Asha", "historical_binding"),
    ("unresolved", None, "unverified_subject"),
    ("unresolved", None, "missing_history"),
    ("unresolved", None, "missing_or_invalid_key"),
]


def bundles():
    # The two controls use the same bytes, metadata, arrival order and cutoff.
    for minute in (18, 18, 23, 31, 35):
        yield minute, {name: v for name, v in feeds().items() if v[1] <= minute}

    def issued():
        return {name: v for name, v in feeds().items() if v[1] <= 23}

    data = issued()
    data["session"][2]["T1"] = issuance(subject="S1")
    data["initial"][2]["M3"] = mapping("M3", 9, 1, "S1")
    yield 23, data
    data = issued()
    data["session"][2]["T1"]["responseElements"]["issuer"] = "https://issuer.example.invalid/other/"
    yield 23, data
    data = issued()
    data["initial"][2]["M1"]["validFrom"] = "2027-01-04T03:12:00Z"
    yield 23, data
    data = issued()
    data["session"][2]["T2"] = issuance("T2", "S1")
    for row in data["session"][2].values():
        del row["responseElements"]["credentials"]["accessKeyId"]
    for row in data["access"][2].values():
        if row["eventCategory"] == "Data":
            del row["userIdentity"]["accessKeyId"]
    yield 23, data


def evaluate(minute, inputs):
    catalog, files = build(inputs)
    raw = encode(catalog) + b"".join(files.values())
    events = [e for page in catalog["pages"] for e in parse(page, files[page["file"]])]
    return digest(raw), assess(events, catalog["scope"], instant(time(minute)))


def check():
    baseline = None
    for i, ((minute, data), expected) in enumerate(zip(bundles(), EXPECTED, strict=True), 1):
        fingerprint, report = evaluate(minute, data)
        claim = report["account_at_issuance"]
        observed = report["s3"]
        if baseline is None:
            baseline = (fingerprint, report)
        if i == 2 and (fingerprint != baseline[0] or canonical(report) != canonical(baseline[1])):
            raise ValueError("The shared evidence pair differs")
        if (claim["status"], claim["account"], claim["reason"]) != expected:
            raise ValueError("Unexpected account conclusion")
        if (
            {k: v for k, v in observed.items() if k != "credential_groups"}
            != {k: v for k, v in baseline[1]["s3"].items() if k != "credential_groups"}
            or observed["requests"] != 28
            or observed["distinct_successful_keys"] != 24
            or len(observed["denied"]) != 4
            or any(
                report[k] != "unknown" for k in ("operator", "endpoint", "exact_signin", "delivery")
            )
        ):
            raise ValueError("Unsupported impact or attribution")
        if i != 9 and set(observed["credential_groups"].get("K7", [])) != {
            f"C{j}" for j in range(1, 29)
        }:
            raise ValueError("Incomplete credential evidence")
        sessions = report["sessions"]
        if i in (1, 2, 9):
            if sessions or (i == 9 and observed["credential_groups"]):
                raise ValueError("Unsupported session join")
        elif len(sessions) != 1 or set(sessions[0]["objects"]) != {f"C{j}" for j in range(1, 29)}:
            raise ValueError("Missing session evidence")
        print(f"P{i:02d}  PASS  {claim['account'] or claim['status']:<12}  {claim['reason']}")
    print("9 controls passed. All retained 24 distinct successful keys and 4 denials.")


if __name__ == "__main__":
    check()
