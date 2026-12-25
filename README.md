# Cyber-Analyst

**Did a suspicious web request cause a cloud read, or did the two just happen seconds apart?**

Cyber-Analyst is a local investigation lab for testing what evidence supports that link. Start with two nearly identical cases. Review the firewall and cloud records, make a decision, then reveal the application trace. Compare what changed and what remains unknown.

**Status · Week 12.** The [security and reliability review](docs/evaluation/security-review.md) covers workspace isolation, session revocation, report redaction, recovery and measured case performance in the synthetic lab. [Read an example handoff](docs/evaluation/handoff.md) or [follow the browser walkthrough](docs/runbooks/handoffs.md) to verify how late evidence changes a decision while the original report stays reproducible.

## Replay all ten investigations

With Docker Compose running Linux containers and Python 3.11 or later, run these commands from the repository root. Use `python3` on Ubuntu.

~~~sh
python scripts/setup_lab.py
python scripts/score.py
~~~

The scorer starts a temporary test database, compares decisions with external answer keys and repeats each delivery. It exits unsuccessfully on disagreement. [See the ten case results](docs/evaluation/queue.txt) or [inspect the queue and rule catalog](docs/runbooks/queue.md).

## What changes when the gateway contradicts itself?

At 10:08 UTC, an allowed request connects to a successful S3 read. At 10:09, a second trusted mapping points to a different interaction. Cyber-Analyst withdraws the attribution and keeps the read, both mappings and the earlier decision. [See the claim diff](docs/evaluation/revisions.txt) or [replay the contradiction](docs/runbooks/revisions.md).

## See the first investigation

At 10:07 UTC, two datasets show the same allowed web request and successful cloud read. At 10:08, the SDK request ID matches the cloud request in only one dataset. The other read remains independent. [Read the recorded comparison](docs/evaluation/first-investigation.txt) or [run all four cases](docs/runbooks/investigation.md).

## Start the local lab

With Docker Compose running Linux containers and Python 3.11+ installed, run these commands from the repository root. On Ubuntu use `python3` for the two Python commands.

~~~sh
python scripts/setup_lab.py
docker compose up --build -d web
python scripts/check_stack.py
~~~

To populate the queue with six synthetic investigations, run these commands and enter the generated `NORTH_PASSWORD` from your local `.env` at the prompt.

~~~sh
docker compose --profile tools build importer
python scripts/demo_reviews.py
~~~

Open [the lab](http://127.0.0.1:8080/) as `north`. Search for `b5e1304f` and select **Web request**. Follow **Compare claim revisions** to see the conflicting gateway records. Switch the cutoff to 10:08 UTC, then **Reset to latest** to see why the 10:09 decision changed. Use **Notes and exports** to cite evidence and download a redacted report. Sign out and try `south` with `SOUTH_PASSWORD` for the catalog-only reader view. Both users see Case 014 under Datasets with different summaries. Keep credentials private and leave HTTP bound to loopback. See the [review walkthrough and API](docs/runbooks/review-api.md) and [Windows and Ubuntu runbook](docs/runbooks/local-lab.md).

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

## Try the investigation

Read the [analyst brief](docs/analyst-brief.md). From a local checkout with Node.js installed, compare the first two cases at the cloud checkpoint. Decide which record would justify linking the events before revealing the trace.

~~~sh
node benchmarks/web/inspect.js cloud
node benchmarks/web/inspect.js trace
~~~

Use `edge` to return to the earliest checkpoint. Each command prints only the records available at that time. Compare the SDK and service request IDs, then write a short handoff. Use `node benchmarks/web/inspect.js trace 3 4` to compare a firewall block with a denial by the storage service.

The exercise contains fictional data, including simulated arrival times. It does not monitor a network or contact a cloud service.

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
| [Threat model](docs/threat-model.md) and [verification log](docs/baseline.md) | Review assumptions, test evidence and limitations |
| [Implementation plan](IMPLEMENTATION_PLAN.md) | Follow the weekly build and acceptance checks |

Please use synthetic examples in issues. Never attach customer records, private logs, session material or credentials.
