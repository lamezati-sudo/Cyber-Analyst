# Replay a disputed S3 attribution

The W6 lab starts with a successful cloud operation. At 10:08 UTC a trusted gateway connects the edge request to an application attempt with the same service request ID as the operation. At 10:09 another trusted record maps the edge request to a different interaction. Both describe the same event time. Which part of your handoff changes?

## Run W6

Use Linux containers and run the following from the repository root. On Ubuntu use `python3`. Keep any existing local database volume. [Local setup](local-lab.md) covers installation and login.

~~~sh
python scripts/setup_lab.py
docker compose up --build -d web
docker compose --profile tools build importer
docker compose run --rm --no-deps importer --user north import b5e1304f0d93c671 --examples
~~~

Enter the local north password privately at each prompt. Copy the returned `dataset_id` UUID in place of DATASET. The synthetic bundle contains seven observations. The cutoff controls which ones the analyst can use.

~~~sh
docker compose run --rm --no-deps importer --user north case DATASET --as-of 2027-01-04T10:07:00Z
docker compose run --rm --no-deps importer --user north case DATASET --as-of 2027-01-04T10:08:00Z
~~~

The first report shows an independent read and asks for the trace. The second recommends escalation. Copy its **Saved decision** UUID in place of BEFORE. Enter a single line such as “Check the authorization decision” after the note command prompts you. Use synthetic text only. The lab stores notes and handoffs in PostgreSQL and prints their full contents to the authenticated terminal. These CLI archives contain private material. For shareable reports use the [redacted export](handoffs.md).

~~~sh
docker compose run --rm --no-deps importer --user north note DATASET BEFORE
docker compose run --rm --no-deps importer --user north handoff DATASET BEFORE
docker compose run --rm --no-deps importer --user north case DATASET --as-of 2027-01-04T10:09:00Z
~~~

Copy the last saved decision UUID in place of AFTER. Compare with the [recorded result](../evaluation/revisions.txt).

~~~sh
docker compose run --rm --no-deps importer --user north history DATASET
docker compose run --rm --no-deps importer --user north diff DATASET BEFORE AFTER
docker compose run --rm --no-deps importer --user north replay DATASET BEFORE
docker compose run --rm --no-deps importer --user north rerun DATASET AFTER
~~~

| Command | What it returns |
| --- | --- |
| `history` | Saved cutoffs, decision IDs, rule versions, reasons, dispositions and the dataset's material revision count. |
| `diff` | Added, removed, changed and unchanged active claims keyed by stable ID. A removed attribution includes both the former support and the withdrawal. |
| `replay` | Original report, policy, claim states and finding ID with separately dated analyst records. No rules run. Each handoff contains the notes present when it was saved. Later notes appear separately. |
| `rerun` | Current policy and rules applied to the original cutoff, raw records and pinned parser projections. Unchanged inputs and rules reuse the decision. A new configuration or rule version produces a separate decision. |
| `case --as-of` | Current rules over all imported evidence visible by that UTC instant. A later import can backfill an old cutoff. Use the saved ID to retrieve the exact prior result. |

## Interpret the diff

- **Added** · `conflict_visible` cites the edge and both live gateway records. Their interaction IDs differ. Ask for authoritative gateway history.
- **Removed** · `web_read_linked` changes from supported to withdrawn. The route finding no longer recommends escalation on that basis.
- **Unchanged** · The independent cloud read, allowed edge request, deployment, advisory and application handling remain. Application handling records the trusted application-to-gateway match. Only the full path attributes the cloud operation to the edge.
- Nothing in this exercise establishes client delivery, theft, exploitation or operator identity.

## Replay rules and limits

Migration 005 adds append-only snapshots to the migration 004 evidence graph. Existing graph rows remain available in storage. The new history starts with decisions made under `web-cloud-2`. No historical notes or decisions are invented for earlier graphs.

A cold query builds each distinct earlier evidence arrival in order, including the first two context records. Simultaneous observations enter together. Both event time and availability must be at or before the cutoff. Replaying the same observations in a different file order gives the same decision. Each request allows up to 64 distinct steps including requested cutoffs, at most 20,000 steps times visible input records, and 30,000 candidate relationships across the replay. The [per-step limits](investigation.md) still apply. Exceeding a limit rolls back the request.

Claim identity combines the scoped dataset, kind and subject. A web attribution uses the cloud observation as its subject. The route review has one stable finding ID per lab dataset. A change to evidence, conflicts, reason, activity or support creates a new claim revision. Repeated transitions from the same parent reuse the earlier revision. Each saved decision pins its own policy, parser versions and rule version. An inactive pending question is closed. A withdrawal records lost support. A later correction can restore support with the same logical claim ID.

A second incompatible mapping creates a conflict even if it arrives later. In the lab-v2.2 adapter an explicit event-v2 gateway correction may name an earlier source ID in `data.supersedes`. It must come from the same trusted producer, arrive strictly later, and match event time, service, environment, build and edge ID. Superseded candidates remain inspectable. An agreeing mapping cannot outvote an incompatible mapping.

The authenticated importer can append and read the history. The [review API](review-api.md) reads published decisions through restricted database views. Notes, handoffs and raw evidence stay outside these views. This is a local synthetic exercise with a single route policy.
