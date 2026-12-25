"""Explain a narrow historical policy slice. Never infer effective authorization."""

from datetime import datetime

from .sources import Event, Row


def resource_match(pattern: object, bucket: str, path: str) -> bool | None:
    prefix = f"arn:aws:s3:::{bucket}/"
    if not isinstance(pattern, str) or not pattern.startswith(prefix):
        return None
    suffix = pattern[len(prefix) :]
    if not suffix or any(s in suffix for s in ("?", "$", "\\")) or "*" in suffix[:-1]:
        return None
    return path.startswith(suffix[:-1]) if suffix.endswith("*") else path == suffix


def statement_match(statement: Row, source: str, target: Row) -> bool | None:
    keys = {"Effect", "Action", "Principal", "Sid"}
    if source == "bucket":
        if set(statement) - keys - {"Resource"} or statement.get("Action") != "s3:GetObject":
            return None
        principal = statement.get("Principal")
        if principal != {"AWS": target["role"]} or target["role_type"] != "Role":
            return None
        return resource_match(statement.get("Resource"), target["bucket"], target["path"])
    if set(statement) - keys - {"Condition"} or statement.get("Action") != "sts:AssumeRoleWithSAML":
        return None
    if not target.get("provider") or statement.get("Principal") != {
        "Federated": target["provider"]
    }:
        return None
    if "Condition" in statement:
        if not target.get("audience") or statement["Condition"] != {
            "StringEquals": {"SAML:aud": target["audience"]}
        }:
            return None
    return True


def describe(policy: Row, source: str, target: Row) -> str:
    statements = policy.get("Statement")
    if (
        set(policy) - {"Version", "Statement", "Id"}
        or policy.get("Version") != "2012-10-17"
        or not isinstance(statements, list)
        or not 1 <= len(statements) <= 32
    ):
        return "unsupported"
    effects = set()
    for statement in statements:
        if not isinstance(statement, dict) or statement.get("Effect") not in ("Allow", "Deny"):
            return "unsupported"
        match = statement_match(statement, source, target)
        if match is None:
            return "unsupported"
        if match:
            effects.add(statement["Effect"])
    if "Deny" in effects:
        return "explicit_deny_in_snapshot"
    return "allow_in_snapshot" if effects else "no_match_in_snapshot"


def context(events: list[Event], source: str, resource: str, at: datetime, target: Row) -> Row:
    current = [
        e
        for e in events
        if e.source == source
        and e.data["resource"] == resource
        and e.data["start"] <= at < e.data["end"]
    ]
    state = "missing_history" if not current else "overlapping_history"
    if len(current) == 1:
        state = describe(current[0].data["policy"], source, target)
    return dict(
        status=state,
        refs=[e.ref for e in current],
        intervals=[
            dict(
                ref=e.ref,
                valid_from=e.data["start"].isoformat(),
                valid_to=e.data["end"].isoformat(),
            )
            for e in current
        ],
    )
