# Import synthetic evidence locally

This CLI accepts the six original [synthetic fixture shapes](../fixture-contract.md), extended observations and a [narrow CloudTrail format](../source-capabilities.md). It reads a bounded local snapshot. It does not contact cloud providers or make an incident decision. Keep real logs, customer data and workplace credentials out of this lab.

## First import

Run these commands at the repository root with Docker running Linux containers. On Ubuntu use `python3`. Existing Week 3 installations should keep their volume and run setup again. The helper appends an importer password if missing and preserves the other generated passwords.

~~~sh
python scripts/setup_lab.py
docker compose up --build -d web
docker compose --profile tools build importer
docker compose run --rm --no-deps importer --user north import 3d28ef10c64185bb --batch-size 2
~~~

Enter the generated `NORTH_PASSWORD` from your private `.env` at the prompt. Never paste it into a command, ticket or screenshot. For unattended tests, use `-T` with a single password line on standard input. The command resolves the user's single active workspace and its synthetic integration on the server. Ambiguous membership is denied. The seeded reader `south` cannot import, list or inspect sources.

On a fresh volume this example accepts six observations. Repeat the last command. The new run should have a different run ID, the same dataset ID and six duplicates. Refresh the [local catalog](http://127.0.0.1:8080/) as north to see the bundle. The catalog also shows the original Case 014. Use the CLI to review provenance.

For the four starter datasets, [run a case investigation](investigation.md) using the returned dataset UUID. The case command applies the operator's route policy after import. It keeps correlation decisions separate from source parsing.

## Follow a record

Copy `dataset_id` and `example_reference` from the result. Replace the uppercase placeholders below. An issue's `reference` also works with inspect.

~~~sh
docker compose run --rm --no-deps importer --user north list DATASET_UUID
docker compose run --rm --no-deps importer --user north inspect DATASET_UUID REFERENCE_UUID
~~~

List returns up to 100 accepted references in UUID order. If `next_after` is present, append `--after NEXT_UUID` for the next page. Inspect verifies the stored bytes against their digest before returning the original run, line number, capture time, digest and projection versions. A conflict points to the first accepted record. Use the explicit `--raw` option only for a permitted local inspection. Its base64 field contains the complete original record and may contain sensitive or malformed input. Base64 provides no confidentiality. Do not log or share it.

| Outcome | Meaning | What to do |
|---|---|---|
| `accepted` | A new source identity was stored and projected. | Inspect its reference. |
| `duplicate` | Already captured bytes matched. | No new logical event is needed. |
| `conflicting` | The identity matched and the captured bytes differed. | Compare both references and investigate the change. |
| `rejected` | A malformed or unsupported record was quarantined. | Use the line and fixed reason to correct the synthetic source. |

Exit code 0 means the run completed without issues. Code 1 means the run completed with quarantined rows or conflicts. Code 2 means an argument, access, input or service problem prevented completion. Inspect the safe error and retry. Container startup failures can have separate Docker exit codes.

## Check source health

After building the importer, use the two bundled adapter examples. Sign in at each prompt as above. Replace DATASET_UUID with the `dataset_id` returned by the relevant import. Omit `--examples` for an operator-selected input root.

~~~sh
docker compose run --rm --no-deps importer --user north import 5a30000000000001 --examples
docker compose run --rm --no-deps importer --user north health DATASET_UUID
docker compose run --rm --no-deps importer --user north import 5a30000000000002 --examples
docker compose run --rm --no-deps importer --user north health DATASET_UUID
~~~

The [CloudTrail example](../../fixtures/adapters/5a30000000000001/) contains three object data observations and one bucket management observation. The management operation does not count as a read in the archive scope. Inspect the references to see one denial and warnings for unconfirmed outcomes or missing fields. The [extended example](../../fixtures/adapters/5a30000000000002/) preserves a final firewall block after two counted rule matches, an independent SDK attempt and a high-severity alert. It declares the gateway unavailable.

Health is a dataset snapshot. The latest run supplies status, checkpoint, counts and coverage declarations. Source totals include distinct accepted observations across runs, including after replay. A reported simulated lag is the latest available observation's arrival time minus its event time, in seconds. It does not measure live delivery latency. Check the interval entries as well as the top-level run state.

| State | Interpretation |
|---|---|
| `unavailable` / `excluded` | The manifest declares a source unavailable or the scope outside collection. |
| `covered_empty` | A completed import has no matching observation in a declared covered scope and time window. This cannot establish that no activity occurred in the real world. |
| `unknown_collection` / `unknown_scope` | Collection settings are missing or unknown, or an observation cannot be assigned to a scope. |
| `conflicting_coverage` | Overlapping declarations disagree or observations contradict a declared gap. |
| `incomplete_import` | A checkpoint exists. Resume the same snapshot before relying on coverage. |
| `partial_import` / `import_failed` | Some or all rows were rejected or conflicting. Review the issue references. A file-level preflight rejection exits with code 2 before creating any run. |

For v2, use a [strict manifest](../../backend/app/contracts.py) with `clock` set to `simulated`. The file adapter is `lab-v2` for events.jsonl or `cloudtrail-s3-v1` for cloudtrail.json. Only the latter supplies a top-level `available_at` for the entire Records array. For JSON envelopes, the CLI's line number is a 1-based array ordinal. A scope denotes the bucket for CloudTrail data, component for inventory or service for other observation families. Start is inclusive and end exclusive. Zero-record v2 deliveries require at least one explicit interval.

## Input boundary

By default the operator chooses a directory by its 16-character lowercase hexadecimal ID under `fixtures/public`. To try another synthetic bundle, place a copy inside an ignored `private/bundles/ID` folder. Set `$env:LAB_BUNDLE_ROOT = './private/bundles'` in PowerShell or `export LAB_BUNDLE_ROOT=./private/bundles` in a Linux shell before running the importer. Use a dedicated directory containing only the synthetic inputs. This operator-controlled mount is read-only. Restore the default by removing the variable. The test service always uses the public samples.

| Input | Enforced limit |
|---|---|
| Directory | Two regular, unlinked files. Use `manifest.json` with either `events.jsonl` or `cloudtrail.json`. |
| Manifest | 64 KiB, one approved stream, up to 20 coverage entries. V1 requires coverage. |
| Stream | 4 MiB, up to 1,000 records, matching SHA-256 and line or array count. V1 requires at least one record. |
| Record | 64 KiB including its terminator, UTF-8, unique JSON keys, at most 12 nested containers |
| Transaction | 1–100 lines per batch, default 50 |

Use the original LF-terminated UTC fixture format when generating data. Lab event and deployment times may include explicit numeric offsets and up to six fractional digits. The importer stores UTC instants and preserves source text. V1 coverage and native CloudTrail event times require UTC. Event time, simulated availability and database ingestion time are distinct.

Path, manifest and stream integrity errors stop before creating a run. A missing ID, malformed JSON, invalid date or unsupported producer rejects just that row. The importer keeps neighboring evidence available even when related events are missing. Declared coverage is a claim from the manifest. Review quarantine and missing inputs before drawing negative conclusions.

## Checkpoints and custody

- The dataset is scoped by organization, synthetic integration and bundle ID. The source key adds the approved producer and source ID. Separate event IDs stay distinct even if a service request ID repeats. Exact JSONL bytes include whitespace and line endings. For CloudTrail the importer keeps each record's JSON bytes. Byte differences under the same identity are retained as conflicts.
- Each batch commits raw bytes, projections, quarantine, counts and the last processed line together. An unfinished run has no completion time. Rerun the command with the same account, parser, manifest and stream. The batch size may change. A modified snapshot is refused while a run is pending. Restore the original inputs to finish it. Coverage is recorded on completion.
- Replaying a completed bundle creates a run receipt. Repeated observations reuse the original evidence. A new parser version adds projections without rewriting old ones. The database keeps deployment validity intervals and declared bucket coverage separately.
- The API role cannot select raw records, manifests or quarantine. The importer role can insert and read evidence but cannot update or delete it. Only checkpoint fields can be updated on runs. Analyst and admin access is checked in the CLI and again for each batch. Application authorization remains necessary. A Docker administrator, database administrator or holder of the importer database credential can bypass the application.
- Data stays in the local PostgreSQL volume until the operator retires that lab. There is no automatic expiry, external archive or independent signature. Remove the dedicated lab volume only when all its records can be discarded. Without retained bytes or a protected backup, later inspection is impossible. Digests detect differences relative to captured bytes and cannot authenticate their supplier.

## Verify

Run `docker compose --profile test run --build --rm test` for isolated PostgreSQL tests. The suite covers interrupted transactions, missing identifiers, malformed rows, clock offsets, input bounds, repeated and conflicting deliveries, version changes and organization collisions. [CI](../../.github/workflows/ci.yml) also runs [the CLI checks](../../scripts/check_import.py) with a fresh disposable project, then restarts the stack and verifies the browser workflow.
