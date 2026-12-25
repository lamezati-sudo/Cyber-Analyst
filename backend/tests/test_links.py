"""Small domain probes with no database or answer files."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from app.investigation import evaluate
from app.links import Event, Policy, active, compare, match, visible

NOW = datetime(2027, 1, 4, 10, 3, tzinfo=UTC)
POLICY = Policy("portal", "lab", ("gateway-lab",), 3, "/summary", "statements", "GetObject")
HOST = dict(service="portal", environment="lab", build="build")
CONTEXT = dict(
    account="test", region="east", role="reader", bucket="statements", key="one", action="GetObject"
)


def event(source: str, identifier: str, **data: object) -> Event:
    return Event(source + "-lab", identifier, source, NOW, NOW, data, "test-1")


APP = event("application", "app", **HOST, **CONTEXT, interaction_id="span", sdk_request_id="req")
CLOUD = event("cloudtrail", "evt", **CONTEXT, request_id="req", outcome="success")
GATEWAY = event("gateway", "map", **HOST, interaction_id="span", edge_id="edge")
EDGE = event("waf", "web", **HOST, decision="ALLOW", route="/summary", edge_id="edge")
DEPLOY = event(
    "deployment", "dep", **HOST, valid_from=NOW.isoformat(), valid_to=None, digest="artifact"
)
CHAIN = [APP, CLOUD, GATEWAY, EDGE, DEPLOY]


def test_retries_distinct_objects_and_unrelated_activity() -> None:
    retry = replace(change(APP, sdk_request_id="r2"), identifier="retry")
    second = replace(change(CLOUD, request_id="r2"), identifier="event2")
    other = replace(change(CLOUD, request_id="r3", bucket="backup"), identifier="other")
    rows = [*CHAIN, retry, second, other]
    case = evaluate(rows, POLICY, NOW)
    assert case == evaluate(reversed(rows), POLICY, NOW)
    assert case["counts"]["successful_reads"] == 3
    assert case["counts"]["linked_reads"] == 2
    assert case["counts"]["distinct_successful_objects"] == 2
    assert other.ref not in case["claims"]["web_read_linked"]
    assert not evaluate(CHAIN, replace(POLICY, route="/other"), NOW)["counts"]["escalations"]


@pytest.mark.parametrize("outcome", ["unknown", "denied", "failed"])
def test_no_success_from_attempt(outcome: str) -> None:
    result = evaluate([APP, change(CLOUD, outcome=outcome), GATEWAY, EDGE, DEPLOY], POLICY, NOW)
    assert result["counts"]["linked_attempts"] == 1
    assert result["counts"]["successful_reads"] == result["counts"]["escalations"] == 0
    assert ("web_attempt_denied" in result["claims"]) == (outcome == "denied")


def test_conflict_does_not_remove_independent_facts() -> None:
    extra = replace(
        change(GATEWAY, interaction_id="different"),
        identifier="later",
        available=NOW + timedelta(seconds=1),
    )
    alert = event("source_alert", "a", severity="high")
    rows = [*CHAIN, alert, extra]
    assert evaluate(rows, POLICY, NOW) == evaluate([*CHAIN, alert], POLICY, NOW)
    case = evaluate(rows, POLICY, extra.available)
    assert case["status"] == "conflicted" and extra.ref in case["conflicts"]
    assert case["counts"]["linked_reads"] == 0 and case["counts"]["successful_reads"] == 1
    assert case["source_alerts"] == [{"evidence": alert.ref, "severity": "high"}]
    assert "cloud_read" in case["claims"]


def test_incomplete_or_mismatched_chain() -> None:
    for invalid in (
        change(EDGE, decision="BLOCK"),
        change(GATEWAY, environment="prod"),
        change(APP, route="/other"),
        change(DEPLOY, valid_to=NOW.isoformat()),
    ):
        rows = [invalid if r.source == invalid.source else r for r in CHAIN]
        case = evaluate(rows, POLICY, NOW)
        assert case["counts"]["successful_reads"] == 1 and not case["counts"]["linked_reads"]
    duplicate = replace(CLOUD, identifier="second")
    assert evaluate([*CHAIN, duplicate], POLICY, NOW)["status"] == "conflicted"


def change(row: Event, **data: object) -> Event:
    return replace(row, data={**row.data, **data})


@pytest.mark.parametrize("field", ["environment", "build", "service", "edge_id"])
def test_correction_requires_same_scope(field: str) -> None:
    correction = replace(
        change(GATEWAY, supersedes="map", interaction_id="other", **{field: "different"}),
        identifier="update",
        available=NOW + timedelta(seconds=1),
    )
    links = match([*CHAIN, correction], POLICY)
    assert all("superseded_mapping" not in link.reasons for link in links)


def test_correction_requires_authority_and_later_arrival() -> None:
    update = replace(change(GATEWAY, supersedes="map", interaction_id="other"), identifier="update")
    for candidate in (
        update,
        replace(update, producer="untrusted", available=NOW + timedelta(seconds=1)),
        replace(update, time=NOW + timedelta(seconds=1), available=NOW + timedelta(seconds=1)),
    ):
        assert all(
            "superseded_mapping" not in link.reasons for link in match([*CHAIN, candidate], POLICY)
        )
    assert evaluate([*CHAIN, update], POLICY, NOW)["reason"] == "conflicting_mapping"
    assert (
        evaluate([*CHAIN, replace(GATEWAY, identifier="copy")], POLICY, NOW)["reason"]
        == "matched_success"
    )


def test_one_conflict_does_not_cancel_an_independent_read() -> None:
    second = [
        replace(change(EDGE, edge_id="other"), identifier="edge2"),
        replace(change(GATEWAY, edge_id="other", interaction_id="span2"), identifier="map2"),
        replace(change(APP, interaction_id="span2", sdk_request_id="req2"), identifier="app2"),
        replace(change(CLOUD, request_id="req2"), identifier="evt2"),
    ]
    bad = replace(change(GATEWAY, interaction_id="third"), identifier="late")
    report = evaluate([*CHAIN, *second, bad], POLICY, NOW)
    assert report["counts"]["successful_reads"] == 2 and report["counts"]["linked_reads"] == 1
    assert list(report["paths"]["web_read_linked"]) == [second[-1].ref]
    assert report["counts"]["escalations"] == 1 and report["conflicts"]


def test_visibility_and_half_open_validity() -> None:
    future = replace(APP, available=NOW + timedelta(microseconds=1))
    assert visible([future, CLOUD], NOW) == [CLOUD]
    assert active([DEPLOY], APP) == [DEPLOY]
    assert not active([change(DEPLOY, valid_to=NOW.isoformat())], APP)
    assert not active([change(DEPLOY, environment="prod")], APP)


@pytest.mark.parametrize("order", [(0, 1, 2, 3, 4), (4, 3, 0, 1, 2), (1, 2, 3, 4, 0)])
def test_alternative_source_arrivals(order: tuple[int, ...]) -> None:
    rows = [
        replace(row, available=NOW + timedelta(seconds=delay))
        for row, delay in zip(CHAIN, order, strict=True)
    ]
    for tick in range(5):
        cutoff = NOW + timedelta(seconds=tick)
        case = evaluate(rows, POLICY, cutoff)
        assert len(case["evidence"]) == tick + 1
        assert case["counts"]["linked_reads"] == int(tick == 4)
        assert case["counts"]["successful_reads"] == int(order[1] <= tick)
        assert case["counts"]["escalations"] == int(tick == 4)
        assert case == evaluate(
            (r for r in reversed(rows) if r.available <= cutoff), POLICY, cutoff
        )


@pytest.mark.parametrize(
    "us,passes", [(3000000, True), (-3000000, True), (3000001, False), (-3000001, False)]
)
def test_clock(us: int, passes: bool) -> None:
    candidate = replace(CLOUD, time=NOW + timedelta(microseconds=us))
    link = compare("sdk_s3", APP, candidate, POLICY)
    assert (link.status == "supported") == passes
    assert (link.valid_from <= candidate.time < link.valid_to) == passes
    assert (
        "clock_tolerance_mismatch"
        in compare("sdk_s3", APP, candidate, replace(POLICY, seconds=0)).reasons
    )


@pytest.mark.parametrize(
    "field", ["account", "region", "role", "action", "bucket", "key", "request_id"]
)
def test_context_and_identifier_mismatches(field: str) -> None:
    link = compare("sdk_s3", APP, change(CLOUD, **{field: "other"}), POLICY)
    assert link.status == "unresolved" and link.reasons


def test_blank_identifiers_and_wrong_id_type() -> None:
    for key in ("", None, " "):
        link = compare(
            "sdk_s3", change(APP, sdk_request_id=key), change(CLOUD, request_id=key), POLICY
        )
        assert "service_request_id_mismatch" in link.reasons
    assert (
        compare("sdk_s3", change(APP, sdk_request_id=CLOUD.identifier), CLOUD, POLICY).status
        == "unresolved"
    )


def test_independent_links_and_conflict() -> None:
    assert [link.status for link in match(CHAIN, POLICY)] == ["supported"] * 3
    other = replace(GATEWAY, identifier="second", data={**GATEWAY.data, "interaction_id": "other"})
    links = match(CHAIN + [other], POLICY)
    assert links == match(list(reversed(CHAIN + [other])), POLICY)
    assert [link.status for link in links if link.kind == "edge_gateway"] == [
        "conflicted",
        "conflicted",
    ]
    assert links[0].status == "supported"
    assert all(link.rule_version and link.evidence for link in links)
    forged = replace(GATEWAY, producer="caller")
    assert "trusted_gateway_mismatch" in compare("edge_gateway", EDGE, forged, POLICY).reasons
    assert (
        "blocked_at_edge"
        in compare("edge_gateway", change(EDGE, decision="BLOCK"), GATEWAY, POLICY).reasons
    )
