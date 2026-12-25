# Import synthetic evidence locally

This CLI accepts the six event shapes in the [synthetic fixture contract](../fixture-contract.md). It reads a bounded local snapshot. It does not contact cloud providers or make an incident decision. Keep real logs, customer data and workplace credentials out of this lab.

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

## Input boundary

By default the operator chooses a directory by its 16-character lowercase hexadecimal ID under `fixtures/public`. To try another synthetic bundle, place a copy inside an ignored `private/bundles/ID` folder. Set `$env:LAB_BUNDLE_ROOT = './private/bundles'` in PowerShell or `export LAB_BUNDLE_ROOT=./private/bundles` in a Linux shell before running the importer. Use a dedicated directory containing only the synthetic inputs. This operator-controlled mount is read-only. Restore the default by removing the variable. The test service always uses the public samples.

| Input | Enforced limit |
|---|---|
| Directory | Only regular, unlinked `manifest.json` and `events.jsonl` files |
| Manifest | 64 KiB, one approved stream, 1–20 coverage entries |
| Stream | 4 MiB, 1–1,000 records, matching SHA-256 and physical line count |
| Record | 64 KiB including its terminator, UTF-8, unique JSON keys, at most 12 nested containers |
| Transaction | 1–100 lines per batch, default 50 |

Use the original LF-terminated UTC fixture format when generating data. The importer also accepts event and deployment timestamps with explicit numeric offsets and up to six fractional digits. It stores UTC instants and preserves source text. Manifest coverage follows the stricter UTC schema. Event time, simulated availability and database ingestion time are distinct.

Path, manifest and stream integrity errors stop before creating a run. A missing ID, malformed JSON, invalid date or unsupported producer rejects just that row. The importer keeps neighboring evidence available even when related events are missing. Declared coverage is a claim from the manifest. Review quarantine and missing inputs before drawing negative conclusions.

## Checkpoints and custody

- The dataset is scoped by organization, synthetic integration and bundle ID. The source key adds the approved producer and source ID. A new request ID stays distinct even if other fields match. Exact bytes include whitespace and line endings. Byte differences under the same identity are retained as conflicts.
- Each batch commits raw bytes, projections, quarantine, counts and the last processed line together. An unfinished run has no completion time. Rerun the command with the same account, parser, manifest and stream. The batch size may change. A modified snapshot is refused while a run is pending. Restore the original inputs to finish it. Coverage is recorded on completion.
- Replaying a completed bundle creates a run receipt. Repeated observations reuse the original evidence. A new parser version adds projections without rewriting old ones. The database keeps deployment validity intervals and declared bucket coverage separately.
- The API role cannot select raw records, manifests or quarantine. The importer role can insert and read evidence but cannot update or delete it. Only checkpoint fields can be updated on runs. Analyst and admin access is checked in the CLI and again for each batch. Application authorization remains necessary. A Docker administrator, database administrator or holder of the importer database credential can bypass the application.
- Data stays in the local PostgreSQL volume until the operator retires that lab. There is no automatic expiry, external archive or independent signature. Remove the dedicated lab volume only when all its records can be discarded. Without retained bytes or a protected backup, later inspection is impossible. Digests detect differences relative to captured bytes and cannot authenticate their supplier.

## Verify

Run `docker compose --profile test run --build --rm test` for isolated PostgreSQL tests. The suite covers interrupted transactions, missing identifiers, malformed rows, clock offsets, input bounds, repeated and conflicting deliveries, version changes and organization collisions. [CI](../../.github/workflows/ci.yml) also runs [the CLI checks](../../scripts/check_import.py) with a fresh disposable project, then restarts the stack and verifies the browser workflow.
