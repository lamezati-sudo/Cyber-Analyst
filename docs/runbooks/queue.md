# Triage and replay ten synthetic cases

Run from the repository root with Docker Compose using Linux containers and Python 3.11 or later. Use `python3` on Ubuntu. [Local setup](local-lab.md) covers installation, the private credentials file and startup checks.

## Run the benchmark

~~~sh
python scripts/setup_lab.py
python scripts/score.py
~~~

The [host scorer](../../scripts/score.py) prints one row per case. It exits with status 1 on a mismatch and lists failures under the affected row. Use `--check` to compare with the [recorded results](../evaluation/queue.txt). A successful `--record` intentionally updates that transcript.

The scorer creates a separate Compose project, migrates a temporary PostgreSQL database and seeds two test analysts. It never needs your regular lab accounts. The [test driver](../../backend/tests/replay_lab.py) receives opaque bundle IDs, cutoff times and a workspace option. The expected answers stay on the host. The driver imports each original delivery again with single-record batches and repeats the investigation. The host compares the complete reports, current cases, update counts, required and forbidden claims, reasons, recommended checks and starter evidence IDs. W8 additionally tests matching identifiers across organizations. The temporary project shuts down after the run.

The first update count includes every material change across the visible evidence timeline. For example, W6 includes an exposure review and two states of the route review. Replay additions should always be zero. These are fixed synthetic regression checks. They provide no estimate of production accuracy or analyst time saved.

## Inspect a queue in the local lab

~~~sh
docker compose up --build -d web
docker compose --profile tools build importer
docker compose run --rm --no-deps importer --user north rules
docker compose run --rm --no-deps importer --user north import d9c317e0afab22c1 --examples
~~~

Use the generated north password privately when prompted. Replace DATASET with the returned UUID.

~~~sh
docker compose run --rm --no-deps importer --user north case DATASET --as-of 2027-01-04T10:08:00Z
docker compose run --rm --no-deps importer --user north queue DATASET
~~~

The `case` command evaluates each visible arrival and publishes material changes transactionally. The `queue` command reads the latest state of each review in this dataset. W8 should show a single high-priority review with ticket LAB-421. Reimport the bundle and rerun the same commands. Its case ID and sequence should stay fixed. The regular south account keeps its reader permissions.

Use the returned `analysis_id` with [historical replay](revisions.md) to see the observations behind a decision. `replay`, `diff` and `rerun` do not publish queue changes. Rule experiments may create a new saved decision. The [browser queue](review-api.md) displays published decisions. External delivery remains outside this exercise.

## Try the extended cases

All times below are on 2027-01-04 UTC. Pass the bundle ID to `import` with `--examples`, then run `case` using the resulting UUID and the full timestamp. Add `--json` to see structured evidence and coverage.

| Case | Bundle | Cutoff | What to inspect |
| --- | --- | --- | --- |
| W5 | `37dfc29a45d1e806` | 10:04 and 10:08 | A critical runtime alert opens first. The later cloud read does not prove a web origin or exploitation. |
| W6 | `b5e1304f0d93c671` | 10:08 and 10:09 | Conflicting mappings withdraw the attribution. The S3 read remains visible. |
| W7 | `e8c4513e19be057f` | 10:04 and 10:09 | A high-priority cloud alert precedes the edge record. Network sensor coverage remains unverified. |
| W8 | `d9c317e0afab22c1` | 10:08 and 10:12 | The export approval applies in only one workspace. A repeated delivery leaves the review open. |
| W9 | `003984e7c92ab281` | 10:08 | A retired artifact matches the advisory. A different digest was serving the request. A missing SDK result warrants a separate coverage check. |
| W10 | `862911cb15bcbf20` | 10:08 | A bucket selector is unavailable. Coverage for another bucket or action cannot fill this gap. |

For W1–W4 use the [starter investigation](investigation.md).

## Decision boundaries

- The [versioned catalog](../../backend/app/catalog_v1.py) records four rules, their input requirements, exclusions, priorities, configuration and test names. Migration 006 installs the definitions. The engine checks that the installed version matches the code. Changes require a new catalog version. Exposure review alone cannot establish exploitation.
- Cases use the workspace, dataset, rule and activity subject. A vendor alert keeps its source reference and severity. Distinct alert IDs group only with a shared explicit activity ID, service, environment and resource. The highest severity survives. A shared timestamp or bucket alone cannot merge incidents.
- An export ticket is operator configuration. A unique successful cloud operation must match the cloud alert's account, region, request ID and clock window. The ticket must cover the workspace, service, environment, role, bucket, exact key, action and times. The owner and ticket remain visible. Approval never closes the review.
- A timed selector in a bundle-v2 coverage entry supplies `source`, `scope`, `action`, `start`, `end`, `available_at` and `status`. Only completed deliveries without rejected or conflicting rows contribute timed selectors. Adjacent covered intervals can jointly cover the request window. Gaps, future declarations, unsupported actions and conflicting overlaps cannot establish collection. Earlier manifests lacking action and availability remain useful in source health only.
- Queue entries, evidence links and audit records are append-only for the importer. New notes and handoffs record the actor, timestamp, decision and content digest. Historical claims retain their original projections. An observed read can answer an SDK question while broader coverage stays unknown.
