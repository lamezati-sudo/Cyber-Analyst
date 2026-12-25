"""Cutoff-bounded identity decisions. No case names or expected results are inputs."""

import re
from datetime import datetime, timedelta

from .policy import context
from .sources import VERSION, Event, Row, expiration, instant, require


def visible(events: list[Event], cutoff: datetime) -> list[Event]:
    seen: dict[tuple[str, str], Event] = {}
    for e in sorted(events, key=lambda x: (x.received, x.ref)):
        if e.received > cutoff:
            continue
        require(e.at <= e.received)
        identity = (e.source, e.native)
        previous = seen.setdefault(identity, e)
        # Fail closed on conflicting duplicates, including different outcome attestations.
        require((previous.raw, previous.data, previous.ref) == (e.raw, e.data, e.ref))
    require(len({e.ref for e in seen.values()}) == len(seen))
    return sorted(seen.values(), key=lambda e: (e.at, e.ref))


def compatible(issue: Event, read: Event, scope: Row) -> bool:
    a, b = issue.data, read.data
    owner = scope["owner"]
    if not re.fullmatch(r"[0-9]{12}", owner):
        return False
    role = scope["role"]
    if not re.fullmatch(f"arn:aws:iam::{owner}:role/[A-Za-z0-9+=,.@_/-]+", role):
        return False
    provider = scope["provider"]
    if not re.fullmatch(f"arn:aws:iam::{owner}:saml-provider/[A-Za-z0-9._-]+", provider):
        return False
    prefix = f"arn:aws:sts::{owner}:assumed-role/{role.split('/')[-1]}/"
    session = a["session"]
    if not isinstance(session, str) or not session.startswith(prefix):
        return False
    name = session[len(prefix) :]
    if not re.fullmatch(r"[\w+=,.@-]{2,64}", name, re.ASCII):
        return False
    role_id = b["role_id"]
    if not isinstance(role_id, str) or not re.fullmatch(r"AROA[A-Z0-9]{12,28}", role_id):
        return False
    try:
        end = expiration(a["expires"])
        start = instant(b["created"])
    except (AttributeError, TypeError, ValueError, OverflowError):
        return False
    return bool(
        a["key"]
        and a["key"] == b["key"]
        and a["recipient"] == b["owner"] == b["account"] == owner
        and b["identity_type"] == "AssumedRole"
        and b["role_type"] == "Role"
        and a["role"] == b["role"] == role
        and a["provider"] == provider
        and b["session"] == session
        and a["principal"] == b["principal"] == role_id + ":" + name
        and start == issue.at <= read.at < end <= start + timedelta(hours=12)
    )


def binding(events: list[Event], issue: Event, scope: Row) -> Row:
    a = issue.data
    answer: Row = dict(
        status="unresolved",
        account=None,
        subject=None,
        mappings=[],
        audits=[],
        reason="unverified_subject",
        next_check="Verify the issuer and stable subject.",
    )
    if (
        a["issuer"] != scope["issuer"]
        or a["subject_type"]
        not in ("persistent", "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent")
        or not isinstance(a["subject"], str)
        or not a["subject"].strip()
        or a["subject"] != a["subject"].strip()
    ):
        return answer
    answer["subject"] = scope["subjects"].get(a["subject"], "stable subject")
    eligible = [
        e
        for e in events
        if e.source in ("mapping", "resolution")
        and e.data["issuer"] == a["issuer"]
        and e.data["subject"] == a["subject"]
        and e.data["provider"] == a["provider"]
        and e.data["tenant"] == scope["tenant"]
        and e.data["start"] <= issue.at < e.data["end"]
    ]
    maps = {e.native: e for e in eligible if e.source == "mapping"}
    answer["issuer"] = scope["issuer_alias"]
    answer["history"] = [
        dict(
            ref=e.ref,
            account=scope["users"].get(e.data["user"]),
            valid_from=e.data["start"].isoformat(),
            valid_to=e.data["end"].isoformat(),
        )
        for e in maps.values()
    ]
    answer["mappings"] = sorted(e.ref for e in maps.values())
    if not maps:
        return dict(
            answer,
            reason="missing_history",
            next_check="Request account history covering the issuance time.",
        )
    confirmed = set()
    superseded = set()
    for e in eligible:
        if e.source != "resolution":
            continue
        winner = maps.get(e.data["confirms"])
        loser = maps.get(e.data["supersedes"])
        if (
            winner
            and loser
            and winner.data["user"] == e.data["user"] != loser.data["user"]
            and e.at >= max(winner.at, loser.at, issue.at)
        ):
            confirmed.add(winner.native)
            superseded.add(loser.native)
            answer["audits"].append(e.ref)
    users = {e.data["user"] for k, e in maps.items() if k not in superseded}
    if confirmed & superseded or len(users) != 1:
        return dict(
            answer,
            status="conflicted",
            reason="conflicting_history",
            next_check="Withdraw account attribution. Reconcile both records with the issuer at issuance.",
        )
    account = scope["users"].get(users.pop())
    if account is None:
        return dict(
            answer,
            reason="unknown_account",
            next_check="Verify the directory object in the issuing tenant.",
        )
    return dict(
        answer,
        status="supported",
        account=account,
        reason="issuer_resolution" if superseded else "historical_binding",
        confirmed=sorted(maps[k].ref for k in confirmed),
        superseded=sorted(maps[k].ref for k in superseded),
        next_check="Check device-bound request evidence separately. Verify delivery independently.",
    )


def assess(events: list[Event], scope: Row, cutoff: datetime) -> Row:
    visible_events = visible(events, cutoff)
    objects = [e for e in visible_events if e.data["kind"] == "object"]
    issues = [e for e in visible_events if e.data["kind"] == "issuance"]
    successes = {
        (e.data["bucket"], e.data["path"]) for e in objects if e.data["outcome"] == "success"
    }
    groups: dict[str, list[str]] = {}
    for e in objects:
        alias = scope["credentials"].get(e.data["key"])
        if alias:
            groups.setdefault(alias, []).append(e.ref)
    observations = dict(
        credential_groups=groups,
        requests=len(objects),
        distinct_successful_keys=len(successes),
        **{
            state: [e.ref for e in objects if e.data["outcome"] == state]
            for state in ("success", "denied", "unknown")
        },
    )
    linked: dict[str, list[str]] = {}
    unlinked: dict[str, list[str]] = {}
    policies: dict[str, Row] = {}
    for read in objects:
        data = read.data
        policies[read.ref] = context(visible_events, "bucket", data["bucket"], read.at, data)
        candidates = [e for e in issues if data["key"] and data["key"] == e.data["key"]]
        if len(candidates) == 1 and compatible(candidates[0], read, scope):
            linked.setdefault(candidates[0].ref, []).append(read.ref)
            continue
        reason = (
            "missing_or_invalid_key"
            if not data["key"]
            else "missing_issuance"
            if not candidates
            else "ambiguous_issuance"
            if len(candidates) > 1
            else "incompatible_session"
        )
        unlinked.setdefault(reason, []).append(read.ref)
    sessions: list[Row] = []
    for issue in issues:
        if issue.ref not in linked:
            continue
        sessions.append(
            dict(
                issuance=issue.ref,
                credential=scope["credentials"].get(issue.data["key"]),
                role_owner_verified=True,
                issued_at=issue.at.isoformat(),
                expires=expiration(issue.data["expires"]).isoformat(),
                objects=linked[issue.ref],
                binding=binding(visible_events, issue, scope),
                trust=context(visible_events, "trust", scope["role"], issue.at, issue.data),
            )
        )
    # A headline must cover the entire set. Keep partial matches scoped to their own rows.
    summary: Row = dict(
        status="unresolved",
        account=None,
        reason="no_objects",
        next_check="Verify the object data selectors and delivery interval.",
    )
    if objects:
        reason = (
            next(iter(unlinked))
            if not sessions and len(unlinked) == 1
            else "multiple_or_partial_sessions"
        )
        summary.update(
            reason=reason,
            next_check="Obtain unique STS issuance and session evidence for the observed requests.",
        )
    if len(sessions) == 1 and not unlinked:
        summary = sessions[0]["binding"]
    signins = [
        e for e in visible_events if e.source == "signins" and e.data["tenant"] == scope["tenant"]
    ]
    evidence = [
        dict(
            ref=e.ref,
            source=e.source,
            kind=e.data["kind"],
            at=e.at.isoformat(),
            received=e.received.isoformat(),
        )
        for e in visible_events
    ]
    return dict(
        version=VERSION,
        cutoff=cutoff.isoformat().replace("+00:00", "Z"),
        account_at_issuance=summary,
        s3=observations,
        sessions=sessions,
        unlinked=unlinked,
        policy_by_request=policies,
        policy_coverage="partial_history_only",
        effective_permissions="unknown",
        signins=[
            dict(
                ref=e.ref,
                success=e.data["success"],
                account=scope["users"].get(e.data["user"]),
                shared_address=bool(
                    e.data["ip"]
                    and any(o.ref != e.ref and o.data["ip"] == e.data["ip"] for o in signins)
                ),
            )
            for e in signins
        ],
        directory_audits=[
            dict(ref=e.ref, targets=len(e.data["targets"]))
            for e in visible_events
            if e.source == "directory" and e.data["tenant"] == scope["tenant"]
        ],
        evidence=evidence,
        operator="unknown",
        exact_signin="unknown",
        endpoint="unknown",
        delivery="unknown",
    )
