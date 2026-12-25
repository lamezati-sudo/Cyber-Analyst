"""Publish one immutable review per workspace and lab slot through restricted tables."""

import argparse
import sys
from datetime import datetime
from typing import Any
from uuid import NAMESPACE_URL, uuid5

import sqlalchemy as sa
from backend.identity.sources import canonical, digest, require
from benchmarks.detection.generate import cases
from sqlalchemy.dialects.postgresql import insert

from app.database import create_engine, datasets
from app.importer import INTEGRATION, Actor, authenticate, authorize, scope
from app.storage_v2 import analyses
from app.storage_v3 import findings, snapshots
from app.storage_v5 import published
from app.storage_v6 import audit
from app.storage_v7 import files, pivots

from .engine import VERSION, Bundle, evaluate, policy
from .explore import demo, project


def save(conn: sa.Connection, actor: Actor, bundle: Bundle, slot: str) -> dict[str, Any]:
    authorize(conn, actor)
    dataset = uuid5(NAMESPACE_URL, "urn:cyber:review:" + VERSION + ":" + slot)
    analysis = uuid5(dataset, VERSION)
    org = actor.organization
    conn.execute(sa.select(sa.func.pg_advisory_xact_lock(uuid5(org, str(dataset)).int >> 65)))
    result = evaluate(bundle, policy())
    # The API view never gets restricted originals, full policy, tenant identifiers or secrets.
    body = {
        key: result[key]
        for key in (
            "version",
            "cutoff",
            "config_id",
            "impact",
            "findings",
            "evidence",
            "assessment",
            "operator",
            "cloud_endpoint",
            "delivery",
        )
    }
    body.update(
        account=result["account"]["account"] or result["account"]["status"],
        count=len(result["evidence"]),
        gaps=sorted({s for values in result["gaps"].values() for s in values}),
    )
    report = dict(format="detection-v1", detection=body)
    prior = conn.scalar(
        sa.select(snapshots.c.report).where(
            scope(snapshots, org, dataset), snapshots.c.analysis_id == analysis
        )
    )
    if prior is not None:
        require(prior == report)
    else:
        conn.execute(
            insert(datasets).values(
                organization_id=org,
                id=dataset,
                integration_id=INTEGRATION,
                case_label="Detection run " + slot,
                summary="Saved detection review",
            )
        )
        common = dict(organization_id=org, dataset_id=dataset)
        conn.execute(
            analyses.insert().values(
                **common,
                id=analysis,
                cutoff=bundle.cutoff,
                rule_version=VERSION,
                policy=result["configuration"],
                input_digest=digest(
                    canonical(
                        sorted(
                            {(e.ref, digest(e.raw)) for e in bundle.cloud}
                            | {(h.ref, digest(h.raw)) for h in bundle.hosts}
                        )
                    )
                ),
            )
        )
        pin = dict(common, analysis_id=analysis)
        conn.execute(snapshots.insert().values(**pin, report=report, states=result))
        for finding in result["findings"]:
            conn.execute(
                findings.insert().values(
                    **pin,
                    id=uuid5(analysis, finding["id"]),
                    decision=finding["rule"],
                    status="review",
                    reason=finding["reason"],
                )
            )
        conn.execute(published.insert().values(**pin))
    doc = project(bundle, result)
    terms = doc.pop("index")
    pin = dict(organization_id=org, dataset_id=dataset, analysis_id=analysis)
    saved = conn.scalar(sa.select(files.c.document).filter_by(**pin))
    if saved is None:
        conn.execute(files.insert().values(**pin, document=doc))
        conn.execute(
            pivots.insert(),
            [dict(pin, **dict(t, at=datetime.fromisoformat(t["at"]))) for t in terms],
        )
    else:
        require(saved == doc)
    audit(
        conn, org, actor.user, dataset, "detection_save", analysis, digest=digest(canonical(report))
    )
    return dict(dataset=str(dataset), analysis=str(analysis), replay=prior is not None, review=body)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--user", required=True)
    parser.add_argument("case", type=int, choices=range(1, 19))
    parser.add_argument("--demo", action="store_true")
    parser.add_argument("--collision", action="store_true")
    args = parser.parse_args()
    try:
        db = create_engine()
        actor = authenticate(db, args.user, sys.stdin.readline().rstrip("\r\n"))
        require(not args.collision or args.case in (2, 3))
        slot = "shared" if args.collision else f"{args.case:02d}"
        bundle = list(cases())[args.case - 1]
        if args.demo:
            require(not args.collision)
            slot = "NovaBank"
            bundle = demo()
        with db.begin() as conn:
            response = save(conn, actor, bundle, slot)
    except Exception:
        parser.exit(
            2, "Detection review unavailable. Check analyst access and the saved version.\n"
        )
    sys.stdout.buffer.write(canonical(response) + b"\n")


if __name__ == "__main__":
    main()
