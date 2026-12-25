# Cyber-Analyst

**Did a suspicious web request cause a cloud read, or did the two just happen seconds apart?**

Cyber-Analyst is a local investigation lab for testing what evidence supports that link. Start with two nearly identical cases. Review the firewall and cloud records, make a decision, then reveal the application trace. Compare what changed and what remains unknown.

**Status · Weeks 1–2.** The offline exercise, synthetic datasets, schemas and validation tests work today. Live collection, provider parsers, a database and the investigation service are future milestones. No account, external telemetry or credentials are required for the exercise.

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
node --test tests/reference.test.js
~~~

On macOS or Linux, use `python3` to create the environment and `.venv/bin/python` for its interpreter. To regenerate separate copies for comparison, run `python benchmarks/web/generate.py --output private/reproduced` with your environment active.

Expected output includes four byte-reproducible bundles, 12 validated checkpoints and six planned scenario definitions. Tests cover cutoff comparisons, reordered records, changed identifiers, invalid dates, untrusted fields, inconsistent references and answers citing evidence from the future.

## Explore the project

| Material | Purpose |
|---|---|
| [Analyst brief](docs/analyst-brief.md) and [review guide](docs/reviewer-guide.md) | Run a fictional investigation before reading the answers |
| [Decision record](docs/decisions/001-release-scope.md) | Understand the intended release and the first two decisions |
| [Scenario data](fixtures/public/) and [contract guide](docs/fixture-contract.md) | Inspect source boundaries, policy, record format and grading rules |
| [Benchmark keys](benchmarks/web/expected/) | Review four runnable cases and six planned scenarios after the exercise |
| [Threat model](docs/threat-model.md) and [verification log](docs/baseline.md) | Review assumptions, test evidence and limitations |
| [Implementation plan](IMPLEMENTATION_PLAN.md) | Follow the weekly build and acceptance checks |

Please use synthetic examples in issues. Never attach customer records, private logs, session material or credentials.
