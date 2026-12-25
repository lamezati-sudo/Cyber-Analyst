# Week 12 · Security and reliability review

The [threat model](../threat-model.md#verification-map) maps nine risks to tests. This review covers the synthetic loopback lab with schema 010. It makes no assurance about production, real customer data or independent testing.

## What changed

- **Session revocation.** Previously, disabling a user stopped requests but reactivation could restore an old cookie. [Migration 010](../../backend/migrations/versions/010_revoke_sessions.py) clears disabled users’ sessions, deletes sessions on disable and locks the active user row during issuance. The API requires a successful insert before setting the cookie. A new sign-in is required after reactivation.
- **Concurrent edits.** Two writers revising one parent can race under repeatable read. The [note route](../../backend/app/review_api.py#L427) reports a conflict on a serialization failure during revision. The client must reload before retrying. A forced audit insert failure rolls the note back.
- **Logging.** The proxy omits access logs and limits error output to critical events. The API disables access logs. PostgreSQL suppresses routine failing statements, parameter values and verbose error details. This reduces diagnostic detail. Keep console logs private, including during troubleshooting.
- **Revision costs.** The [revision writer](../../backend/app/revisions.py) now groups sequence lookups, reuses matching transitions and batches inserts of new claim identities within the existing transaction. The scope still includes the organization and dataset.

## Evidence and recovery

| Exercise | Observed result |
|---|---|
| Two workspaces reuse dataset, ingestion and raw evidence identifiers | The same evidence reference resolves to a denial in one workspace and success in the other. Queue items, notes, counts and reports remain scoped. Foreign evidence and report lookups return 404. |
| Incomplete manifest or event stream, invalid dates and time zones | Incomplete bundles fail validation. Four invalid timestamps or chronologies are quarantined and the neighboring valid record retains original bytes and UTC time. |
| Interrupted transaction, duplicate delivery and conflicting note edits | Resumed imports match a clean run. All ten fixed investigations pass with zero added updates on replay. Concurrent edits produce one 201 and one 409. |
| Missing or revoked authority | A reader cannot review investigations or export. An old session remains invalid after reactivation. Analysts must sign in again. |
| Database restart and outage | The disposable stack preserved the signed-in workspace across restart. With the database offline, readiness and authenticated data requests returned 503. After recovery, the original session worked and the logged-out user remained signed out. |
| Service roles | Neither lab_api nor lab_import can update, delete or truncate the tested source, quarantine, audit, note or report tables. Both roles received permission denials for update and delete attempts against both audit tables. |
| Private marker | The test retrieved the saved note through its authorized route. The marker, six local passwords and session cookie value were absent from tested error responses, case data, Markdown and JSON exports, four service logs and five deployed frontend files. A separate test checks stored report bytes against a synthetic source marker. |

### Reproduce the deployment checks

Follow the [stack job](../../.github/workflows/ci.yml) in order on a fresh runner with Compose project `cyber-analyst-ci`. The importer, case, revision and queue checks populate the examples used by the browser and deployment tests. On that disposable project only, run the following after loading the fixtures and building the importer.

~~~sh
python scripts/check_review.py
python scripts/score.py --check
python scripts/check_stack.py --cycle
python scripts/check_boundaries.py
npm --prefix frontend ci
npm --prefix frontend run test:browser
~~~

The cycle stops and restarts the database. The [boundary check](../../scripts/check_boundaries.py) writes a synthetic note, requests both formats, inspects container logs and reads the deployed nginx files in memory. Its database privilege probes use empty predicates within a rolled-back transaction. Chrome exercises account changes and inert markup. The regular lab was separately upgraded from 009 to 010 with its persistent volume intact. The checks cover the exercised paths and literal marker values. Other error paths, transformed values and operator-managed logs remain outside this sample.

## Dependency and configuration review

Run `python scripts/check_dependencies.py --list` from the repository root with Python 3.14 for the resolved inventory. The reviewed snapshot contains 47 backend packages excluding the project, 170 frontend package paths including build and optional dependencies, and five fixture-tool pins. These counts overlap across environments. The app uses FastAPI, SQLAlchemy, psycopg, Argon2 and Uvicorn. The browser runtime uses React, React DOM and scheduler.

- [Inventory checks](../../scripts/check_dependencies.py) validate registry origins and declared artifact hash formats, the Python version constraint, frontend manifest agreement and exact fixture pins. CI installs with `uv sync --locked` and `npm ci`, and checks the root Python environment with `python -m pip check`.
- Root fixture pins lack artifact hashes. Image tags can move. These checks establish what the manifests select and how they are installed. They do not check advisories, attest packages or guarantee that any dependency is safe.
- [Compose checks](../../scripts/check_compose.py) verify generated distinct credentials, repeat setup, loopback publishing, isolated test storage and the importer’s read-only mounts. The API and importer use separate database credentials. The web service gets no Compose credentials. Never publish rendered Compose configuration.
- The named `lab-data` volume persists raw bytes, quarantine, decisions, notes, reports, audit and session state across restarts. There is no timed evidence purge. Passwords in the local ignored `.env`, input files, browser downloads and any backups have separate lifetimes. Only remove a specifically identified disposable volume once its contents can be discarded. The test database uses separate temporary storage. Encryption at rest, backup recovery and legal retention rules remain unverified.

## Bounded laptop measurement

From the repository root, run this separately from the database test suite. It resets only the isolated `lab_test` tables and needs Docker Desktop and the generated lab settings.

~~~sh
docker compose --profile test run --build --rm test pytest -q -s -p no:cacheprovider tests/profile_lab.py
~~~

[Workload](../../backend/tests/profile_lab.py) · The W4 fixture plus 94 distinct synthetic denials yields 100 JSONL records (35,862 bytes), 95 denied attempts and one linked attempt. Batch size is 50. Each pass validates the input, imports it, investigates at a fixed cutoff and requests the saved case with an authenticated in-process API client. Checks require 100 events returned, expected counts, no import issues, and 100 duplicates on each repeat.

**Machine** · Dell Inspiron 15 3520, Intel Core i5-1155G7, four cores and eight threads, 23.75 GiB usable RAM, Windows 11 Home build 26300. Docker Engine 29.10.2, Compose 5.8.1, Linux guest with eight CPUs and 11.55 GiB RAM, Python 3.14.11 and PostgreSQL 17.12.

**Method** · Cold means the first pass on a new dataset after startup, migration and login. OS and database caches were left intact. Warm values are the median of five identical redeliveries, reusing saved work. Timings use a monotonic clock. Queue lookup, authentication setup, the proxy, browser and external network are outside the case query. SQL counts are cursor executions, including batched statements as one execution. Cursor time includes driver round trips and excludes commit overhead.

| Phase | Before cold / warm ms | After cold / warm ms | After warm range ms | SQL calls before → after, cold | After warm calls | After cold cursor ms |
|---|---:|---:|---:|---:|---:|---:|
| Import | 817.24 / 511.81 | 776.71 / 480.07 | 415.20–580.63 | 315 → 315 | 214 | 297.89 |
| Build and persist case | 1077.97 / 138.99 | 630.29 / 126.17 | 93.13–177.76 | 389 → 92 | 45 | 421.83 |
| Fetch pinned case | 62.91 / 29.73 | 35.02 / 30.49 | 29.42–40.22 | 3 → 3 | 3 | 16.09 |

Both runs completed with zero errors. Peak Linux test-process RSS was 183,920 KiB before and 183,848 KiB after, excluding PostgreSQL and Docker. One cold sample per version and background laptop activity limit timing comparisons. The clearest change is 297 fewer SQL executions on the first case build. Repeated ingestion still performs per-record integrity and projection checks. These measurements cannot establish production throughput or tail latency.
