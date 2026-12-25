# Cyber-Analyst

**Did a suspicious web request cause a cloud read, or did the two just happen seconds apart?**

Cyber-Analyst is a local investigation lab. Compare two nearly identical incidents, inspect the evidence behind each link and replay what the analyst could have known at a particular time. When a late gateway record contradicts an earlier decision, the original handoff remains available alongside the correction.

[Watch the one-minute walkthrough](docs/walkthrough.mp4) · [Read a redacted handoff](docs/evaluation/handoff.md) · [Inspect benchmark results](docs/evaluation/results.md)

**Can a laptop be tied to a cloud session by its IP?** · [Compare Sysmon and Zeek](docs/runbooks/endpoint.md) · [Read the P14 handoff](docs/evaluation/endpoint-handoff.md)

**[Full MVP acceptance record](docs/acceptance/full-mvp.md)** · 32 checks on a pinned synthetic lab, including the four fixture adapters and two-analyst handoff. [Inspect the measurements](docs/acceptance/lab-evidence.json).

**Investigation workspace** · [Trace a sign-in, inspect 14 relationships and hand a case to another analyst](docs/runbooks/investigations.md)

**Cloud identity exercise** · [Replay a disputed SAML attribution](docs/runbooks/cloud-identity.md) · [Compare four saved handoffs](docs/evaluation/identity-handoffs.md)

**0.1.0 local candidate** · [Release review and package verification](docs/releases/0.1.0.md) · [Changelog](CHANGELOG.md) · [Backup and recovery](docs/runbooks/recovery.md)

**Scope** · All evidence is fictional. The lab works with bounded files on a trusted computer. It has no live network collector, vulnerability scanner or alert delivery service. It cannot establish exploitation, theft or a human identity from a successful read. See the [support matrix](docs/support-matrix.md) and [security review](docs/evaluation/security-review.md).

**Independent reviewers wanted** · [Try the ten-minute handoff exercise](docs/evaluation/w2-review.md) and tell us where the evidence or wording was unclear. Use only the fictional lab records.

The [independent evaluation kit](docs/evaluation/review.md) includes matched exercises, a local searchable timeline and a grading rubric. Human evaluation is pending. No project license has been selected.

## Choose a starting point

| Goal | What you need |
|---|---|
| [Compare evidence offline](#try-the-investigation) | Node.js 24. No packages, credentials or Docker. |
| [Take over the NovaBank case](docs/runbooks/investigations.md) | Start the Docker lab, run `python scripts/detection_lab.py --demo` and open **Explore** as north. |
| [Investigate a burst during an approved export](docs/runbooks/detections.md) | Run `python -m benchmarks.detection.demo` with Python 3.11+. Try five rules across 18 synthetic cases. |
| [Trace one flow across two sensors](docs/runbooks/endpoint.md) | Run `python -m backend.endpoint` with Python 3.11+. Use Docker to save or resume an import. |
| [Investigate a disputed cloud account](docs/runbooks/cloud-identity.md) | Run `python -m backend.identity` with Python 3.11+. Docker is optional for saving the handoffs. |
| [Explore the browser and export a case](#start-the-local-lab) | Docker with Linux containers and Compose, Python 3.11+ and a browser. No cloud account or real credentials. |
| [Replay ten investigations](#replay-all-ten-investigations) | Docker and Python. The scorer uses a separate temporary database. |

Clone once or extract the repository archive. Run commands from the repository root. On Ubuntu replace `python` with `python3`.

~~~sh
git clone https://github.com/lamezati-sudo/Cyber-Analyst.git
cd Cyber-Analyst
~~~

## Try the investigation

Read the [analyst brief](docs/analyst-brief.md). Start at 10:07 UTC.

~~~sh
node benchmarks/web/inspect.js cloud
~~~

Both cases show an allowed request and a successful S3 read. Before revealing the next record, decide whether that establishes a connection. Now advance one minute.

~~~sh
node benchmarks/web/inspect.js trace
~~~

Follow `edge_id` through the gateway, then `interaction_id` to the application. Compare the application's `sdk_request_id` with the cloud `request_id`. They match in Case 01 and differ in Case 02. Check the operation, workload, resource and time as well. [Compare the recorded decisions](docs/evaluation/first-investigation.txt).

~~~sh
node benchmarks/web/inspect.js trace 3 4
~~~

Case 03 was blocked at the edge. Case 04 reached the storage service and was denied. Use `edge` in place of `trace` to return to the earliest checkpoint. The offline exercise prints available records and leaves the judgment to you. The backend below computes and saves decisions.

## Start the local lab

Start Docker (on Windows, Docker Desktop with Linux containers). The first build downloads public packages and container images. Use a trusted single-user computer and keep the service on loopback.

~~~sh
python scripts/setup_lab.py
docker compose --profile test config --quiet
python scripts/check_compose.py
docker compose up --build -d web
python scripts/check_stack.py
~~~

Look for `Readiness, login, isolation and logout passed.` The initial investigation queue is empty. Open the generated `.env` privately in an editor. The next command sequence prompts for the value of `NORTH_PASSWORD`. Enter it at the prompt and keep the file out of screenshots.

~~~sh
docker compose --profile tools build importer
python scripts/demo_reviews.py
~~~

The walkthrough uses six examples. The extended browser regression suite also uses the W3 and W4 controls prepared by the [disposable stack job](.github/workflows/ci.yml).

The loader prints six bundle IDs, decision reasons and analysis IDs. Open [http://127.0.0.1:8080/](http://127.0.0.1:8080/) and sign in as `north` with the same password.

1. Search for `b5e1304f` and open **Web request**. Choose 10:08 UTC on January 4, 2027. At this cutoff the evidence supports a link to one successful read.
2. Choose **Reset to latest**, then **Compare claim revisions**. At 10:09 the same edge ID maps to two interactions. The web attribution is withdrawn and the independent cloud read remains. [Inspect the change](docs/evaluation/revisions.txt).
3. Open **Notes and exports** and export Markdown. Compare the reason `conflicting_mapping`, the evidence ledger and the next check with the [sample handoff](docs/evaluation/handoff.md). Fresh installations generate their own record and report IDs.
4. Sign out. Try `south` with `SOUTH_PASSWORD` for a catalog-only reader in another workspace. Compare the two summaries of Case 014 under **Datasets**.

The [browser guide](docs/runbooks/review-api.md) also walks through the first two cases. See [cited notes and exports](docs/runbooks/handoffs.md) to reproduce a previous report after an edit.

### Stop, restart or reset

Stop the lab with `docker compose stop`. Keep its `.env` and database volume together. To resume the same lab, run the following commands.

~~~sh
docker compose up -d web
python scripts/check_stack.py
~~~

For a clean reset without losing the original evidence, [start a separate project with fresh storage](docs/runbooks/local-lab.md#reset-without-deleting-an-existing-lab). For port conflicts, missing credentials or startup errors, see [troubleshooting](docs/runbooks/local-lab.md#troubleshooting).

## Replay all ten investigations

~~~sh
python scripts/setup_lab.py
python scripts/score.py --check
~~~

The scorer compares decisions with external keys, repeats every delivery and compares the output with the [published transcript](docs/evaluation/queue.txt). Expect `10 passed, 0 failed.` and zero replay additions. A mismatch returns a nonzero exit code. See the [rule catalog](docs/runbooks/queue.md), [benchmark methods and limitations](docs/evaluation/results.md) and [separate timing measurements](docs/evaluation/security-review.md#bounded-laptop-measurement). Technical tests alone cannot measure time saved by analysts.

## Import and replay six records

With the lab running, build the importer and enter the generated north password when prompted.

~~~sh
docker compose --profile tools build importer
docker compose run --rm --no-deps importer --user north import 3d28ef10c64185bb --batch-size 2
~~~

On a fresh lab, the first run accepts six records. Run the second command again to see six duplicates and zero new events. Refresh the browser to see the dataset. The [evidence import guide](docs/runbooks/evidence-import.md) explains source references, inspection permissions, quarantine and recovery.

Replace DATASET_UUID with the returned `dataset_id`. This sample has a linked but denied operation. Check how the evidence changes at each cutoff.

~~~sh
docker compose run --rm --no-deps importer --user north case DATASET_UUID --checkpoints
~~~

## Try the source adapters

Use the [health walkthrough](docs/runbooks/evidence-import.md#check-source-health) to compare an unavailable gateway with a covered interval that contains no object data events. The [capability report](docs/source-capabilities.md) explains which fields come from simulations, which provider-shaped records were tested and what remains unverified.

## Verify the project

The commands below run from the repository root. The tested environment used Python 3.14 and Node 24. Python dependencies are for the contract tests. The Node tests use built-in modules.

~~~powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe benchmarks/web/generate.py --check
.\.venv\Scripts\python.exe -m benchmarks.web.validate
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
node --test tests/reference.test.js tests/regression.test.js
~~~

On macOS or Linux, use `python3` to create the environment and `.venv/bin/python` for its interpreter. To regenerate separate copies for comparison, run `python benchmarks/web/generate.py --output private/reproduced` with your environment active.

The frozen v1 validator reports four starter bundles, 12 checkpoints and six planned scenario definitions. Those six scenarios now run as extended bundles through the ten-case scorer. Tests cover cutoff comparisons, reordered records, changed identifiers, invalid dates, untrusted fields, inconsistent references and answers citing evidence from the future.

## Explore the project

| Material | Purpose |
|---|---|
| [Analyst brief](docs/analyst-brief.md) and [review guide](docs/reviewer-guide.md) | Run a fictional investigation before reading the answers |
| [Decision record](docs/decisions/001-release-scope.md) | Understand the intended release and the first two decisions |
| [Scenario data](fixtures/public/) and [contract guide](docs/fixture-contract.md) | Inspect source boundaries, policy, record format and grading rules |
| [Benchmark keys](benchmarks/web/expected/) | Review the decision requirements for all ten synthetic cases |
| [Schema reference](docs/schema-reference.md) and [support matrix](docs/support-matrix.md) | Follow an observation from the input file to a cited report and check supported sources |
| [Threat model](docs/threat-model.md) and [verification log](docs/baseline.md) | Review assumptions, test evidence and limitations |
| [Implementation plan](IMPLEMENTATION_PLAN.md) | Follow the weekly build and acceptance checks |

See [Contributing](CONTRIBUTING.md) for tests and fictional reproductions. Use [security reporting](SECURITY.md) for sensitive concerns. Keep customer records, private logs, credentials and session material out of public issues.
