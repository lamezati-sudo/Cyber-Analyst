"""A single allowlisted handoff produces both immutable download representations."""

import json
from typing import Any
from uuid import UUID

import sqlalchemy as sa
from fastapi import HTTPException
from sqlalchemy.dialects.postgresql import insert

from app.bundle import digest
from app.notebook import Export, Notebook
from app.storage_v6 import reports

Doc = dict[str, Any]


def project(book: Notebook, key: UUID, assessments: list[Doc]) -> Doc:
    s = book.saved
    # Never copy a source payload, selector, user-entered note or resource name.
    rows = book.conn.execute(
        sa.text("""
        SELECT e.raw_id,e.digest,e.manifest_digest,e.run_id,e.line,e.normalization_version,
               e.parser_version,e.action,o.representative
        FROM review_evidence e LEFT JOIN review_objects o USING(organization_id,dataset_id,analysis_id,raw_id)
        WHERE e.organization_id=:organization_id AND e.dataset_id=:dataset_id AND e.analysis_id=:analysis_id
    """),
        book.scope(),
    ).all()
    provenance = {r.raw_id: r for r in rows}
    aliases: dict[str, str] = {}
    by_ref = {o.ref: str(o.raw_reference) for o in s.evidence}

    def cite(refs: list[str]) -> list[str]:
        if any(r not in by_ref for r in refs):
            raise HTTPException(503, "Unresolved evidence")
        return [by_ref[r] for r in refs]

    evidence = []
    objects: dict[str, list[str]] = {}
    for o in s.evidence:
        p = provenance.get(o.raw_reference)
        if not p or p.parser_version != o.parser:
            raise HTTPException(503, "Missing evidence provenance")
        ref = str(o.raw_reference)
        if o.ref in s.claims.get("cloud_read", []) and p.representative:
            alias = aliases.setdefault(p.representative, f"Object {len(aliases) + 1}")
            objects.setdefault(alias, []).append(ref)
        evidence.append(
            dict(
                id=ref,
                source=o.source,
                action=p.action if p.action in {o.source, "GetObject"} else None,
                time=o.time.isoformat(),
                available_at=o.available_at.isoformat(),
                outcome=o.outcome
                if o.outcome in {"success", "denied", "unknown", "failed", "ALLOW", "BLOCK"}
                else None,
                parser=o.parser,
                normalization=p.normalization_version,
                import_run=str(p.run_id),
                line=p.line,
                sha256=p.digest,
                manifest_sha256=p.manifest_digest,
            )
        )

    if len(objects) != s.counts["distinct_successful_objects"] or any(
        not set(a["citations"]) <= set(by_ref.values()) for a in assessments
    ):
        raise HTTPException(503, "Incomplete evidence")
    links = [
        dict(
            kind=link.kind,
            status=link.status,
            confidence=link.confidence,
            matched=link.matched,
            reasons=link.reasons,
            evidence=cite(link.evidence),
        )
        for link in s.links
    ]
    gaps = {
        k: cite(v)
        for k, v in s.claims.items()
        if k
        in {
            "network_gap_visible",
            "coverage_gaps_visible",
            "object_scope_unknown",
            "link_unresolved",
        }
    }
    for status in ("unknown", "conflicting"):
        attempts = [c.attempt for c in s.coverage if c.status == status]
        if attempts:
            gaps["collection_" + status] = cite(attempts)
    if s.conflicts:
        gaps["unresolved_attribution"] = cite(s.conflicts)
    return dict(
        schema_version="redacted-v1",
        report_id=str(key),
        scope=dict(
            workspace=str(book.org),
            dataset_id=str(s.dataset_id),
            case_id=str(s.case_id),
            analysis_id=str(s.analysis_id),
            as_of=s.as_of.isoformat(),
            window=[v.isoformat() for v in s.window],
            clock_tolerance_seconds=s.clock_tolerance_seconds,
        ),
        decision=s.decision,
        reason=s.reason,
        explanation=s.explanation,
        status=s.status,
        next_record=s.next_record,
        limits=s.limits,
        counts=s.counts,
        claims={k: cite(v) for k, v in sorted(s.claims.items())},
        supported_links=[link for link in links if link["status"] == "supported"],
        rejected_alternatives=[link for link in links if link["status"] != "supported"],
        conflicts=cite(s.conflicts),
        route_mismatches=cite(s.route_mismatches),
        affected_keys=objects,
        denials=cite(s.claims.get("cloud_denied", [])),
        coverage=[
            dict(
                source=c.source,
                status=c.status,
                start=c.start.isoformat(),
                end=c.end.isoformat(),
                evidence=cite([c.attempt]),
            )
            for c in s.coverage
        ],
        gaps=gaps,
        analyst_assessments=assessments,
        versions=dict(policy=s.policy_version, rule=s.rule_version, catalog=s.catalog_version),
        exclusions=[
            "Synthetic evidence available at the saved cutoff only. Missing collection cannot establish inactivity.",
            "Object aliases group successful bucket/key pairs within this report only. Names and keys are withheld.",
            "Raw records, identities, addresses, request parameters, private note text and retired note versions are excluded.",
        ],
        evidence=evidence,
    )


def literal(value: Any) -> str:
    # One inline code span per value. Contain delimiters, controls and raw HTML
    # even if a Markdown reader enables HTML or automatic link detection.
    raw = json.dumps(value, ensure_ascii=True)
    if isinstance(value, str):
        raw = raw[1:-1]
    for char in "`<>&":
        raw = raw.replace(char, f"\\u{ord(char):04x}")
    return "`" + (raw or "—") + "`"


def markdown(doc: Doc) -> bytes:
    # Short labels point back to the exact UUIDs in the evidence ledger.
    labels = {
        row["id"]: f"E{n:02d}" for n, row in enumerate(doc.get("evidence", []), 1) if "id" in row
    }

    def display(value: Any) -> str:
        if isinstance(value, list):
            return ", ".join(literal(labels.get(str(v), v)) for v in value) or "None recorded"
        return literal(value)

    lines = ["# Cyber Analyst · Synthetic case handoff", ""]
    for name, title in (
        ("decision", "Decision"),
        ("reason", "Reason"),
        ("explanation", "Basis"),
        ("status", "Attribution"),
        ("next_record", "Next evidence"),
    ):
        if name in doc:
            lines.extend([f"**{title}**  {literal(doc[name])}", ""])
    lines.extend(["Evidence labels refer to records in the ledger at the end of this report.", ""])
    sections = {
        "claims": "Computed claims and citations",
        "conflicts": "Conflicting evidence",
        "supported_links": "Supported links",
        "rejected_alternatives": "Rejected or unresolved links",
        "affected_keys": "Affected keys · report-local aliases",
        "denials": "Denied operations",
        "route_mismatches": "Route mismatches",
        "counts": "Observed counts",
        "coverage": "Collection coverage",
        "gaps": "Evidence gaps",
        "limits": "Limits on conclusions",
        "analyst_assessments": "Analyst assessments · separate from computed claims",
        "scope": "Scope and cutoff",
        "versions": "Versions",
        "exclusions": "Input and disclosure exclusions",
        "evidence": "Evidence ledger",
    }
    for name, title in sections.items():
        if name not in doc:
            continue
        value = doc[name]
        lines.extend(["## " + title, ""])
        if not value:
            lines.extend(["None recorded.", ""])
        elif isinstance(value, dict):
            for field, item in value.items():
                lines.append(f"- {literal(field)}  {display(item)}")
        else:
            for row in value:
                if isinstance(row, dict):
                    if name == "evidence" and "id" in row:
                        lines.extend(["### " + labels[row["id"]], ""])
                    lines.append(
                        "- " + "\n  - ".join(f"{literal(k)}  {display(v)}" for k, v in row.items())
                    )
                    lines.append("")
                else:
                    lines.append("- " + display([row]))
        if lines[-1]:
            lines.append("")
    for name in ("schema_version", "report_id"):
        if name in doc:
            lines.append(f"**{name}**  {literal(doc[name])}")
    return ("\n".join(lines) + "\n").encode()


def export(book: Notebook, request: Export) -> tuple[UUID, bytes]:
    assessments = book.assessments() if not request.report_id else []
    key = request.report_id or book.report_id(assessments)
    scope = dict(**book.scope(), id=key)
    column = reports.c.json_bytes if request.format == "json" else reports.c.markdown_bytes
    content = book.conn.scalar(sa.select(column).filter_by(**scope))
    if content is None:
        if request.report_id:
            raise HTTPException(404, "Report unavailable")
        doc = project(book, key, assessments)
        encoded = (json.dumps(doc, indent=2, ensure_ascii=True) + "\n").encode()
        rendered = markdown(doc)
        book.conn.execute(
            insert(reports)
            .values(**scope, author=book.user, json_bytes=encoded, markdown_bytes=rendered)
            .on_conflict_do_nothing()
        )
        content = encoded if request.format == "json" else rendered
    result = bytes(content)
    book.log("export_" + request.format, key, digest(result))
    return key, result
