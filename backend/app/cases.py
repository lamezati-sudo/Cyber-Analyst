"""Read a single authenticated dataset and atomically persist the evidence graph."""

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid5

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import insert

from app.bundle import Problem, decode, digest, instant, validator
from app.catalog_v1 import WORKSPACES
from app.database import organizations
from app.importer import Actor, authorize, scope
from app.investigation import evaluate
from app.links import RULE, Event, Policy, visible
from app.queue import publish, rules
from app.revisions import States, frozen, save
from app.storage_v1 import events, normalized, runs
from app.storage_v2 import analyses, entities, observations, references, relationships
from app.storage_v4 import selectors
from app.triage import assess

MAX_EVENTS = 1000
MAX_STEPS = 64


def configuration() -> dict[str, Any]:
    folder = (
        Path(os.environ["SCHEMA_DIR"])
        if "SCHEMA_DIR" in os.environ
        else Path(__file__).resolve().parents[2] / "config"
    )
    config = decode((folder / "lab-policy.json").read_bytes())
    if not validator("policy").is_valid(config):
        raise Problem("Check the operator policy against policy-v1")
    return config


def policy_for(config: dict[str, Any]) -> Policy:
    route = config["route_policy"]
    return Policy(
        config["service"],
        config["environment"],
        tuple(config["trusted_gateway_producers"]),
        config["clock_tolerance_seconds"],
        route["route"],
        route["bucket"],
        route["unexpected_action"],
    )


def entity(row: Event) -> tuple[str, str]:
    field = {
        "waf": "edge_id",
        "gateway": "interaction_id",
        "application": "sdk_request_id",
        "cloudtrail": "request_id",
        "deployment": "digest",
        "inventory": "digest",
        "source_alert": "vendor_alert_id",
    }.get(row.source)
    if field and row.value(field):
        return {"sdk_request_id": "request_id"}.get(field, field), row.value(field)
    return "source_record", row.ref


def persist(
    conn: sa.Connection,
    actor: Actor,
    dataset: UUID,
    cutoff: datetime,
    config: dict[str, Any],
    rows: list[Event],
    raw: dict[str, UUID],
    summary: dict[str, Any],
) -> tuple[UUID, bool]:
    payload = json.dumps(
        [
            RULE,
            config,
            summary["selectors"],
            cutoff.isoformat(),
            [(r.ref, str(raw[r.ref]), r.parser) for r in rows],
        ],
        sort_keys=True,
    )
    signature = digest(payload.encode())
    analysis = uuid5(dataset, signature)
    base = dict(organization_id=actor.organization, dataset_id=dataset)
    inserted = conn.scalar(
        insert(analyses)
        .values(
            **base,
            id=analysis,
            cutoff=cutoff,
            rule_version=RULE,
            policy=config,
            input_digest=signature,
        )
        .on_conflict_do_nothing()
        .returning(analyses.c.id)
    )
    if inserted is None:
        return analysis, False
    base["analysis_id"] = analysis
    nodes: dict[UUID, dict[str, Any]] = {}
    facts = []
    for row in rows:
        kind, key = entity(row)
        node = uuid5(dataset, kind + "/" + key)
        nodes[node] = dict(**base, id=node, kind=kind, identifier=key)
        start, end = row.bounds()
        facts.append(
            dict(
                **base,
                raw_id=raw[row.ref],
                entity_id=node,
                parser_version=row.parser,
                event_time=row.time,
                available_at=row.available,
                valid_from=start,
                valid_to=end,
            )
        )
    if facts:
        conn.execute(entities.insert(), list(nodes.values()))
        conn.execute(observations.insert(), facts)
    edges = []
    citations = []
    for link in summary["links"]:
        identity = uuid5(analysis, json.dumps([link["kind"], link["origin"], link["candidate"]]))
        edges.append(
            dict(
                **base,
                id=identity,
                kind=link["kind"],
                origin=raw[link["origin"]],
                candidate=raw.get(link["candidate"]),
                status=link["status"],
                confidence=link["confidence"],
                matched=list(link["matched"]),
                reasons=list(link["reasons"]),
                rule_version=link["rule_version"],
                valid_from=datetime.fromisoformat(link["valid_from"]),
                valid_to=datetime.fromisoformat(link["valid_to"]),
            )
        )
        for ref in link["evidence"]:
            citations.append(dict(**base, relationship_id=identity, raw_id=raw[ref]))
    if edges:
        conn.execute(relationships.insert(), edges)
        conn.execute(references.insert(), citations)
    return analysis, True


def investigate(
    db: sa.Engine, actor: Actor, dataset: UUID, as_of: str | None, *, rerun: UUID | None = None
) -> list[dict[str, Any]]:
    config = configuration()
    policy = policy_for(config)
    cutoffs = [instant(as_of)] if as_of is not None else [instant(t) for t in config["cutoffs"]]
    summaries = []
    with db.begin() as conn:
        authorize(conn, actor)
        # Allocate claim sequences serially, including concurrent retries.
        conn.execute(
            sa.select(
                sa.func.pg_advisory_xact_lock(uuid5(actor.organization, str(dataset)).int >> 65)
            )
        )
        if rerun:
            saved = frozen(conn, actor, dataset, rerun)["report"]
            cutoffs = [instant(saved["as_of"])]
        workspace = conn.scalar(
            sa.select(organizations.c.name).where(organizations.c.id == actor.organization)
        )
        if not workspace or workspace not in WORKSPACES:
            raise Problem("No approved investigation policy for this workspace")
        config = {
            **config,
            "organization": workspace,
            "catalog_version": rules(conn, actor)["version"],
        }
        if rerun:
            declarations = saved.get("selectors", [])
        else:
            declarations = list(
                conn.scalars(
                    sa.select(selectors.c.declaration)
                    .where(
                        scope(selectors, actor.organization, dataset),
                        selectors.c.available_at <= max(cutoffs),
                    )
                    .order_by(selectors.c.id)
                    .limit(101)
                )
            )
        if len(declarations) > 100:
            raise Problem("Limit selector history to 100 scoped declarations")
        if not conn.scalar(
            sa.select(runs.c.id).where(scope(runs, actor.organization, dataset)).limit(1)
        ):
            raise Problem("Check the dataset reference and import history")
        # Pin the projection created by the original import. Later reprocessing
        # must not replace historical inputs simply because its version sorts last.
        query = (
            sa.select(
                events.c.id,
                events.c.source,
                events.c.source_event_id,
                events.c.producer,
                normalized.c.parser_version,
                normalized.c.event_time,
                normalized.c.available_at,
                normalized.c.source_fields,
            )
            .select_from(
                events.join(normalized).join(
                    runs,
                    sa.and_(
                        events.c.organization_id == runs.c.organization_id,
                        events.c.dataset_id == runs.c.dataset_id,
                        events.c.run_id == runs.c.id,
                        normalized.c.parser_version == runs.c.parser_version,
                    ),
                )
            )
            .where(
                scope(events, actor.organization, dataset),
                normalized.c.available_at <= max(cutoffs),
                normalized.c.event_time <= max(cutoffs),
            )
            .limit(MAX_EVENTS + 1)
        )
        if rerun:
            # A later import may backfill older source times. Only use the
            # original raw IDs and projections when evaluating saved inputs.
            query = query.where(
                sa.exists(
                    sa.select(1)
                    .select_from(observations)
                    .where(
                        scope(observations, actor.organization, dataset),
                        observations.c.analysis_id == rerun,
                        observations.c.raw_id == events.c.id,
                        observations.c.parser_version == normalized.c.parser_version,
                    )
                )
            )
        records = conn.execute(query).all()
        if len(records) > MAX_EVENTS:
            raise Problem("Select a smaller dataset or earlier cutoff for the lab investigation")
        data = [
            Event(
                r.producer,
                r.source_event_id,
                r.source,
                r.event_time,
                r.available_at,
                r.source_fields,
                r.parser_version,
            )
            for r in records
        ]
        raw = {event.ref: r.id for event, r in zip(data, records, strict=True)}
        # Build every evidence-time prefix even on a cold request for the last
        # decision. Simultaneous arrivals form one atomic evidence set.
        steps = sorted(
            set(cutoffs)
            | {max(r.available, r.time) for r in data}
            | {instant(d["available_at"]) for d in declarations}
        )
        if len(steps) > MAX_STEPS or len(steps) * len(data) > 20000:
            raise Problem("Reduce the number of evidence arrivals or choose an earlier cutoff")
        previous: States = {}
        by_cutoff = {}
        total_links = 0
        for cutoff in steps:
            authorize(conn, actor)
            rows = visible(data, cutoff)
            try:
                report = evaluate(rows, policy, cutoff)
                assess(
                    report,
                    rows,
                    policy,
                    cutoff,
                    workspace,
                    [d for d in declarations if instant(d["available_at"]) <= cutoff],
                )
            except ValueError as exc:
                raise Problem("Check case size and source identity uniqueness") from exc
            total_links += len(report["links"])
            if total_links > 30000:
                raise Problem("Reduce the number of alternatives in the replay")
            report["rule_version"] = RULE
            for link in report["links"]:
                link["rule_version"] = RULE
            analysis, created = persist(conn, actor, dataset, cutoff, config, rows, raw, report)
            if not created:
                snapshot = frozen(conn, actor, dataset, analysis)
                previous = snapshot["states"]
                by_cutoff[cutoff] = snapshot["report"]
                if not rerun:
                    publish(conn, actor, dataset, analysis, cutoff, snapshot["report"], raw)
                continue
            for item in report["evidence"]:
                item["raw_reference"] = str(raw[item["ref"]])
            report.update(
                dataset_id=str(dataset),
                analysis_id=str(analysis),
                policy_version=config["schema_version"],
                clock_tolerance_seconds=policy.seconds,
            )
            report = json.loads(json.dumps(report))
            previous = save(conn, actor, dataset, analysis, report, previous, raw)
            if not rerun:
                publish(conn, actor, dataset, analysis, cutoff, report, raw)
            by_cutoff[cutoff] = report
        summaries = [by_cutoff[t] for t in cutoffs]
    return summaries


def render(reports: list[dict[str, Any]]) -> str:
    output = []
    for report in reports:
        c = report["counts"]
        output.extend(
            [
                f"\n{report['as_of']}  |  {report['decision']}  |  {report['reason']}",
                f"Dataset {report['dataset_id']}  ·  {report['rule_version']}  ·  {report['policy_version']}",
                f"Saved decision {report['analysis_id']}",
                report["explanation"],
                f"Observed GetObject attempts {c['observed_attempts']}  ·  successes {c['successful_reads']}  ·  denials {c['denied_attempts']}  ·  unknown {c['unknown_results']}  ·  failures {c['failed_attempts']}",
                f"Linked attempts {c['linked_attempts']}  ·  linked reads {c['linked_reads']}  ·  distinct successful objects {c['distinct_successful_objects']}",
                "Evidence available at this cutoff",
            ]
        )
        for item in report["evidence"]:
            actions = ", ".join(item["rule_actions"])
            output.append(
                f"  {item['ref']}  {item['time']}  {item['outcome'] or ''}  {item['raw_reference']}"
            )
            if actions:
                output.append(
                    f"    Rule matches  {actions}  ·  Final decision  {item['outcome'] or 'unknown'}"
                )
            if item.get("mapping"):
                output.append(
                    "    Mapping  "
                    + "  ".join(f"{k}={v}" for k, v in sorted(item["mapping"].items()))
                )
            if item["warnings"]:
                output.append("    Source limits  " + ", ".join(item["warnings"]))
        for alert in report["source_alerts"]:
            output.append(f"  Independent alert {alert['evidence']}  {alert['severity']}")
        output.append("Relationships and alternatives")
        if not report["links"]:
            output.append("  No link candidates are visible at this cutoff.")
        for origin in report["route_mismatches"]:
            output.append(
                f"  Unresolved  {origin}  ·  the recorded route differs from the edge route"
            )
        for link in report["links"]:
            output.append(
                f"  {link['status']}  {link['kind']}  {link['origin']} -> {link['candidate'] or 'missing'}"
            )
            output.append(
                f"    Matched {', '.join(link['matched']) or 'none'}  ·  [{link['valid_from']}, {link['valid_to']})"
            )
            if link["reasons"]:
                output.append("    Reasons " + ", ".join(link["reasons"]))
        output.append("Claims and references")
        for key, refs in sorted(report["claims"].items()):
            output.append(f"  {key}  {' '.join(refs)}")
        for entry in report["work"]:
            output.append(f"Review  {entry['rule']}  {entry['priority']}  {entry['disposition']}")
        for coverage in report["coverage"]:
            output.append(
                f"Coverage  {coverage['resource']}  {coverage['action']}  {coverage['status']}"
            )
        output.extend(report["limits"])
        output.append(f"Next  {report['next_record']}  ({' to '.join(report['window'])})")
    return "\n".join(output)
