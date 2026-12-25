"""Synthetic field probes. No configuration or provider credentials required."""

import json
from pathlib import Path
from uuid import uuid4

import pytest
from test_bundle import FIXTURES, KEY

from app.adapters import LabAdapter, Projection, parse, select_adapter
from app.bundle import Problem, cloudtrail_records, load

SAMPLES = Path("/examples") if Path("/examples").is_dir() else FIXTURES.parent / "adapters"
NATIVE = "5a30000000000001"
EXTENDED = "5a30000000000002"


def project(key: str, index: int, **changes: object) -> Projection:
    bundle = load(SAMPLES, key)
    record = json.loads(bundle.lines[index])
    record.update(changes)
    ref = uuid4()
    result = parse(select_adapter(bundle), json.dumps(record).encode(), ref)
    assert result.raw_id == ref
    return result


def test_original_formats_and_scope() -> None:
    families = set()
    for path in FIXTURES.iterdir():
        bundle = load(FIXTURES, path.name)
        adapter = select_adapter(bundle)
        for line in bundle.lines:
            ref = uuid4()
            p = parse(adapter, line, ref)
            assert p.raw_id == ref and p.parser_version == adapter.version
            row = json.loads(line)
            assert p.source_id == row["id"] and p.source == row["source"]
            assert p.producer == row["producer"] and p.original_time == row["event_time"]
            assert p.available_at == row["available_at"]
            assert all(p.fields[k] == v for k, v in row["data"].items())
            families.add(p.source)
            if p.source == "waf":
                assert p.outcome == row["data"]["decision"]
                assert p.fields["rule_actions"] == [row["data"]["rule_action"]]
            if p.source == "application":
                assert "missing_attempt" in p.warnings and "missing_route" in p.warnings
            if p.source == "inventory":
                assert "component_version_unavailable" in p.warnings
    assert families == {"waf", "application", "gateway", "inventory", "deployment", "cloudtrail"}


def test_edge_final_disposition_and_missing_fields() -> None:
    edge = project(EXTENDED, 0)
    assert edge.fields["rule_actions"] == ["COUNT", "COUNT"] and edge.outcome == "BLOCK"
    partial = project(
        EXTENDED,
        0,
        data=dict(service="portal", environment="lab", route="/", rule_actions=["COUNT"]),
    )
    assert partial.outcome is None and not partial.correlation
    assert {"missing_edge_id", "missing_final_disposition", "missing_observed_address"} == set(
        partial.warnings
    )


def test_span_attempt_and_vendor_alert() -> None:
    span = project(EXTENDED, 1)
    assert span.fields["attempt"] == 2 and span.correlation["sdk_request_id"] == "LABREQUEST000100"
    assert span.fields["route"] == "/summary"
    fields = {**span.fields, "sdk_request_id": None}
    missing = project(EXTENDED, 1, data=fields)
    assert (
        "missing_sdk_request_id" in missing.warnings and "sdk_request_id" not in missing.correlation
    )
    alert = project(EXTENDED, 2)
    assert alert.fields["severity"] == "high" and alert.source_id == "runtime-01"
    assert alert.resource == "portal-worker" and alert.outcome is None and not alert.correlation
    with pytest.raises(Problem):
        project(EXTENDED, 2, producer="external")


def test_no_trust_override_or_format_guessing() -> None:
    rows = load(FIXTURES, KEY).lines
    gateway = next(json.loads(s) for s in rows if json.loads(s)["source"] == "gateway")
    for injected in (
        dict(producer="untrusted"),
        dict(trusted=True),
        dict(data={**gateway["data"], "traceparent": "untrusted"}),
    ):
        with pytest.raises(Problem):
            parse(LabAdapter(), json.dumps({**gateway, **injected}).encode(), uuid4())
    with pytest.raises(Problem):
        parse(LabAdapter(), load(SAMPLES, EXTENDED).lines[0], uuid4())
    with pytest.raises(Problem):
        parse(select_adapter(load(SAMPLES, NATIVE)), rows[0], uuid4())


def test_native_boundaries_and_original_bytes() -> None:
    bundle = load(SAMPLES, NATIVE)
    stream = (SAMPLES / NATIVE / "cloudtrail.json").read_bytes()
    assert len(bundle.lines) == 4
    assert [json.loads(r) for r in bundle.lines] == json.loads(stream)["Records"]
    assert all(r in stream for r in bundle.lines)
    exact = b'{ "nested": [ "}", { "k": ",[" } ] }'
    assert cloudtrail_records(b'{"Records": [ ' + exact + b", {} ]}", 2) == [exact, b"{}"]
    for invalid in (
        b'{"Records":[]}',
        b'{"Records":[1],"other":true}',
        b'{"Records":[1],"Records":[2]}',
        b'{"Records":[1,2]}',
    ):
        with pytest.raises(Problem):
            cloudtrail_records(invalid, 1)


def test_native_outcome_identity_and_scope() -> None:
    denied = project(NATIVE, 0)
    assert denied.outcome == "denied" and denied.source == "cloudtrail"
    assert denied.correlation == {"request_id": "LABREQUEST000001"}
    assert denied.source_id != denied.correlation["request_id"]
    assert denied.resource == "statements/lab/one%20two+three.pdf"
    assert denied.fields["account"] == "000000000000"
    assert denied.fields["role"].endswith(":role/lab-reader")
    assert denied.fields["session_arn"] != denied.fields["role"]
    assert denied.available_at == "2027-01-04T10:08:00Z"
    assert project(NATIVE, 1).outcome == "unknown"
    missing = project(NATIVE, 2)
    assert not missing.correlation and missing.resource is None and missing.outcome == "unknown"
    assert {"missing_request_id", "missing_account", "missing_key", "missing_principal"} <= set(
        missing.warnings
    )
    management = project(NATIVE, 3)
    assert management.category == "management" and management.source != "cloudtrail"
    assert management.action == "GetBucketLocation"
    assert project(NATIVE, 1, responseElements={"errorCode": "AccessDenied"}).outcome == "denied"
    assert project(NATIVE, 1, errorCode="NoSuchKey").outcome == "failed"
    assert project(NATIVE, 0, responseElements={"errorCode": "NoSuchKey"}).outcome == "unknown"


@pytest.mark.parametrize(
    "changes",
    [
        {"eventVersion": "2.00"},
        {"eventVersion": "1.12"},
        {"eventID": None},
        {"eventCategory": "Management"},
        {"eventSource": "ec2.amazonaws.com"},
        {"eventName": "ListBuckets"},
        {"managementEvent": True},
        {"requestParameters": []},
        {"eventTime": "2027-01-05T10:00:00Z"},
        {"readOnly": False},
        {"requestID": ""},
        {"requestParameters": {"key": "x" * 1025}},
        {"userIdentity": {"sessionContext": "bad"}},
    ],
)
def test_narrow_cloudtrail_support(changes: dict[str, object]) -> None:
    with pytest.raises(Problem):
        project(NATIVE, 0, **changes)


def test_manifest_format_binding(tmp_path: Path) -> None:
    source = SAMPLES / NATIVE
    path = tmp_path / NATIVE
    path.mkdir()
    (path / "cloudtrail.json").write_bytes((source / "cloudtrail.json").read_bytes())
    for field, value in (
        ("adapter", "lab-v2"),
        ("path", "../cloudtrail.json"),
        ("count", 1),
        ("sha256", "0" * 64),
    ):
        manifest = json.loads((source / "manifest.json").read_bytes())
        manifest["files"][0][field] = value
        (path / "manifest.json").write_text(json.dumps(manifest))
        with pytest.raises(Problem):
            load(tmp_path, NATIVE)
