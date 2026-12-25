# Security investigation platform — implementation plan

**Working plan • December 2026 • Graduation target May 2027**<br>
**First delivery:** a local, reproducible web-to-cloud investigation with a testable answer to one question.

> A firewall flagged a request to a customer portal. Seconds later, a cloud role read a statement. What evidence connects those events, what would disprove the connection, and what remains unknown?

The first release succeeds when an independent reviewer can import the records, reach a defensible decision, inspect every supporting record, replay a late contradiction and reproduce the corrected handoff. The larger product adds endpoint, network, identity and permission context and then operational integrations.

## Navigation

1. [Starting point and first work session](#1-starting-point-and-first-work-session)
2. [Release boundaries and calendar](#2-release-boundaries-and-calendar)
3. [Architecture and project layout](#3-architecture-and-project-layout)
4. [Contracts and investigation logic](#4-contracts-and-investigation-logic)
5. [Sixteen-week build sequence](#5-sixteen-week-build-sequence)
6. [Tests, benchmark and independent review](#6-tests-benchmark-and-independent-review)
7. [Release and portfolio checklist](#7-release-and-portfolio-checklist)
8. [Full lab MVP](#8-full-lab-mvp)
9. [Pilot and longer-term development](#9-pilot-and-longer-term-development)
10. [How to run each work session](#10-how-to-run-each-work-session)

## 1. Starting point and first work session

### Read these files in order

| File | How to use it |
|---|---|
| [Release scope](docs/decisions/001-release-scope.md) | Defines the first question and the evidence required to answer it. |
| [Fixture contract](docs/fixture-contract.md) | Defines the event families, time rules and evaluation criteria. |
| [Reviewer guide](docs/reviewer-guide.md) | Interview prompts, assumptions and the independent review procedure. |
| [Offline exercise](README.md#try-the-investigation) and [tests](tests/reference.test.js) | Compare the same cases at three checkpoints. |
| [Case definitions](benchmarks/web/expected/) | Keep the grading keys separate from runtime inputs. |

**Decision on scope.** The more recent web-to-cloud preview supersedes the earlier recommendation to build full Entra federation first. Both investigations belong in the project. Build them in sequence. The full lab must still meet all 32 checks in section 8. No genuine customer data, public deployment, live cloud subscription or operational response permission is needed to start.

**Current state.** The [full MVP acceptance record](docs/acceptance/full-mvp.md) verifies 32 checks on one synthetic candidate. The [local lab](docs/runbooks/local-lab.md) includes authenticated workspaces, PostgreSQL and a [browser queue and case view](docs/runbooks/review-api.md). Reviewers can change cutoffs, inspect redacted records, compare claim revisions, cite evidence in notes and [export a frozen handoff](docs/runbooks/handoffs.md). The [Week 12 security review](docs/evaluation/security-review.md) covers isolation, recovery and a bounded performance measurement. The [frozen benchmark](docs/evaluation/results.md) reproduced across two clean runs. The [walkthrough](docs/walkthrough.mp4) and [reviewer kit](docs/evaluation/review.md) are ready. The [investigation workspace](docs/runbooks/investigations.md) adds six indexed search types, cited relationships and case handoffs. The [five-rule benchmark](docs/runbooks/detections.md) covers P01–P18 with saved reviews and browser evidence lookup. The [network and endpoint replay](docs/runbooks/endpoint.md) checks one local process against Zeek evidence while preserving the separate cloud decision. The [identity replay](docs/runbooks/cloud-identity.md) reconstructs a disputed directory binding from read-only synthetic exports and archives four revisions in PostgreSQL. The [0.1.0 local candidate](docs/releases/0.1.0.md) passed the release checks. Human evaluation and licensing remain pending. The [import CLI](docs/runbooks/evidence-import.md) stores versioned observations and reports source health. The [queue and scorer](docs/runbooks/queue.md) support all ten synthetic investigations, scoped evidence and repeat delivery checks. Live collection and external alert delivery remain planned work.

### Start here — first 90 minutes of week 1

- [x] **0–10 minutes.** Run baseline checks from the workspace root. See [recorded results](docs/baseline.md).
- [x] **10–30 minutes.** Compare Case 01 and Case 02 using the public fixture viewer, reviewing both at the cloud checkpoint before the trace. [Record conclusions](docs/baseline.md) at all three cutoffs.
- [x] **Exercise follow-up.** Verify the evidence visible at each cutoff using the command-line exercise and regression tests.
- [x] **30–45 minutes.** Confirm this is the intended project root. Initialize local Git with `git init -b main` if still uninitialized. Add a `.gitignore` before staging anything. Exclude secrets, private captures, local database volumes, generated exports, caches, virtual environments and dependency folders. Keep small synthetic fixtures and lockfiles tracked. Review the staged diff.
- [x] **45–65 minutes.** Create `docs/decisions/001-release-scope.md`. Record the first question above, the W1 and W2 distinction, supported data types, excluded features, test environment and the definition of success. Use a fictional organization.
- [x] **65–90 minutes.** Create `benchmarks/web/expected/W01.json` and `W02.json` with required and forbidden claims, evidence and next records at each cutoff. Keep answers separate from the inputs. Review and commit the baseline.

```powershell
Get-Location
git --version
node --version
python --version
node --test tests/reference.test.js
```

**First checkpoint.** At 10:07 UTC, both cases must leave the request-to-object link unresolved. At 10:08, Case 01 supports a linked unexpected read. Case 02 has a different SDK request ID and leaves the cloud event independent. Neither case establishes theft. This small distinction drives the implementation.

### Local environment for week 3

Use Git, Python and Docker Compose. Windows checks used Node 24.17.0, Python 3.14.6, Docker Engine 29.10.2 and Compose 5.8.1. The containers use Python 3.14, Node 24 for the build and PostgreSQL 17. The application lockfiles are `backend/uv.lock` and `frontend/package-lock.json`.

Start Docker Desktop with its Linux engine. On Windows, if the shell cannot locate Docker, update the current shell path before checking both the client and server.

```powershell
$env:Path = "C:\Program Files\Docker\Docker\resources\bin;$env:Path"
docker version
docker compose version
python scripts/setup_lab.py
```

Follow the [local lab runbook](docs/runbooks/local-lab.md) for Windows and Ubuntu setup, sign-in, test isolation and recovery. Use real PostgreSQL for database integration tests.

## 2. Release boundaries and calendar

| Milestone | What a reviewer can actually do | Completion evidence |
|---|---|---|
| Existing exercise | Compare four prepared cases at three cutoffs | Node regression suite and command-line walkthrough |
| First working investigation, end of week 6 | Import two cases, query evidence by cutoff and see different link decisions | PostgreSQL integration tests and a reproducible command-line transcript |
| Preview candidate, end of week 11 | Triage a case, inspect records, change the evidence cutoff, annotate and export | Browser walkthrough and a redacted report |
| Graduation release, end of week 16 | Run W1–W10, inspect failures and assess the method independently | Tagged source candidate, clean installation test, benchmark report and demonstration |
| Full lab MVP, after graduation preview | Reconstruct the separate Zeek, Sysmon, Entra and CloudTrail investigation | All 32 checks, end-to-end demonstration and P01–P18 replay results |
| Authorized pilot and beyond | Operate selected read-only connectors with measured reliability | Security review, source-specific validation, operating procedures and pilot results |

**Planning assumption.** One student, 16 productive weeks, approximately 10–12 hours per week on average. The 170 hours below are an estimate. They cover the graduation preview only. Reserve April 26 through graduation for exams, fixes, interviews and demonstrations. Re-estimate at the end of weeks 2, 5 and 11.

| Weeks in 2027 | Budget | Work | Depends on |
|---|---:|---|---|
| 1–2, Jan 4–17 | 18 h | Scope, practitioner input and scenarios | Existing exercise |
| 3–5, Jan 18–Feb 7 | 36 h | Repository, secure foundation, evidence import | Stable fixture format |
| 6–8, Feb 8–28 | 36 h | Correlation, revisions and queue decisions | Reproducible normalized events |
| 9–11, Mar 1–21 | 32 h | API, investigation interface and handoff | Tested claim snapshots |
| 12–14, Mar 22–Apr 11 | 32 h | Security, benchmarking and external evaluation | Usable end-to-end candidate |
| 15–16, Apr 12–25 | 16 h | Packaging, final verification and release | Recorded results and reviewed limitations |
| **Total** | **170 h** | | |

**When time gets tight.** Drop decorative dashboards, custom graph rendering, live integrations, optional native adapters and extra filters first. Keep one validated ingestion path, trusted correlation, W1–W10, isolation, provenance, redaction, replay and clean setup. If only synthetic normalization works, label the release a synthetic investigation lab. If a critical safety or correctness test fails, keep it a private development candidate until fixed. Record any missed targets openly.

## 3. Architecture and project layout

Use a modular monolith. Keep source decoding separate from analysis. Make the correlation engine a Python library that can run in tests without a server. Use the same decision logic for the CLI, API, UI, exports and benchmark.

```text
Local synthetic bundle or approved read-only export
  -> bounded import job -> source adapter -> validation and quarantine
  -> raw evidence + versioned normalized records in PostgreSQL
  -> time-aware relationships -> versioned claims -> findings and case queue
  -> authenticated FastAPI -> React case view and redacted handoffs
                                  |
                         notes and audit history
```

| Layer | Initial choice | Responsibility |
|---|---|---|
| Backend | Python, FastAPI, Pydantic, SQLAlchemy, Alembic | Validated contracts, migrations, authorization and APIs |
| Storage | PostgreSQL, relational columns plus JSONB | Tenant-scoped evidence, immutable revisions, indexes and references |
| Import and replay | Python CLI with bounded local jobs | Checkpoints, retries and evaluation in deterministic order |
| UI | TypeScript, React, Vite | Present server decisions, evidence and changes between cutoffs |
| Tests | pytest, real PostgreSQL, frontend component tests, Playwright or equivalent | Domain correctness through browser and clean setup |
| Delivery | Docker Compose and CI | One local stack with repeatable fixtures, migrations and tests |

Start the preview with a CLI importer using the same backend package. Add a worker when queued ingestion is introduced. Run scheduled jobs separately from HTTP requests. Defer Redis, a graph database, ML and distributed services until there is a measured need.

### Proposed folders to create gradually

```text
Cyber/
  IMPLEMENTATION_PLAN.md
  tests/                        fixture and checkpoint regression tests
  README.md
  .env.example
  .gitignore
  compose.yaml
  backend/
    pyproject.toml
    migrations/
    app/
      api/ auth/ database/ cli/
      connectors/ normalization/ evidence/
      correlation/ detections/ investigations/ reports/
    tests/
      unit/ integration/ security/
  frontend/
    src/
      api/ components/ features/
    tests/
  benchmarks/
    web/                      generator, expected/, manifests, scorer
    identity/                 later P01–P18 suite
  fixtures/public/             synthetic inputs only
  docs/
    decisions/ schemas/ sources/ rules/ evaluation/ runbooks/
  scripts/
  .github/workflows/
```

Keep benchmark labels and hidden truth outside the application data path and runtime container. Keep real logs, database dumps and credentials outside the repository. Keep the fixture viewer independent of grading keys. Give the application its own tests.

## 4. Contracts and investigation logic

### 4.1 Input bundle

Define `bundle-v1` before implementing parsers. Use a directory of JSON Lines files and a small manifest. Avoid arbitrary compressed uploads and remote URLs in the first release. Each case runs in a separate dataset so two exercises may reuse the same synthetic identifiers safely.

- Manifest fields include schema version, opaque dataset ID, scenario clock, file list, declared adapter versions, expected record counts, file digests and supplied coverage intervals. The operator selects the approved source configuration and target workspace.
- The authenticated context supplies the organization. An input file cannot grant itself authority, set tenant membership or declare a gateway trusted. For synthetic tests, supply a separate local configuration that explicitly marks the simulated trust boundary.
- Use UTC dates and timestamps with offsets. Keep original timestamp text and precision. Store event time, observation time when present, ingestion time, alert time and relationship validity separately. In replay, store a synthetic availability time distinct from wall-clock ingestion.
- For each adapter document required, optional and unavailable fields, examples, known omissions, field transformations, rejected formats, tested versions and deduplication scope. Use the technical references in the fixture contract to verify native formats before claiming support.

**Example normalized event for a synthetic S3 operation** — the identifier and outcome below are illustrative. The backend supplies platform IDs and scope. Preserve the underlying source fields in a separate evidence record.

```json
{
  "organization_id": "lab-a",
  "dataset_id": "run-07",
  "integration_id": "cloud-lab",
  "source": "cloudtrail",
  "source_event_id": "evt-54",
  "event_id": "event-074",
  "event_time": "2027-01-04T10:03:02Z",
  "observed_time": null,
  "ingested_at": "2027-01-05T09:00:00Z",
  "available_at": "2027-01-04T10:07:00Z",
  "event_category": "cloud",
  "event_action": "GetObject",
  "outcome": "success",
  "resource_id": "statements/demo-07.pdf",
  "correlation_ids": {"service_request_id": "s3-40"},
  "source_fields": {"account": "demo-01", "region": "us-east-1", "role": "portal-reader"},
  "raw_evidence_id": "raw-074",
  "normalization_version": "1"
}
```

### 4.2 Inputs and their limits

| Record family | Minimum usable fields for its relevant link | If unavailable |
|---|---|---|
| Edge or WAF | Source instance, event time, service, observed address when available, request ID, matched rule actions and final disposition | Retain the alert. Withhold the request link if its ID or disposition is missing. |
| Gateway mapping | Validated producer, edge ID, internal interaction ID, service, environment, time | Treat external trace headers as untrusted. The application operation may still stand alone. |
| Application operation | Interaction, workload, route template, deployed build, SDK attempt and returned service request ID, operation, resource and time | Present app behavior without claiming a matching S3 event. |
| Deployment and package finding | Asset or service, artifact digest, deployment interval, advisory status and observation date | Mark exposure unresolved. Never infer that installed software was exploited. |
| S3 data event | Source event ID, service request ID when present, principal context, action, bucket and key, account, region, event time and result evidence | Count only outcomes the supported parser can establish. Preserve failures and unknowns. |
| Runtime or cloud alert | Vendor alert ID, source severity, time, affected workload or resource | Preserve independent alert priority. Keep request attribution separate. |
| Coverage and business context | Scope, time interval, selector or capture status, approval reference and expected route policy | Show unknown coverage or purpose. An approval applies only within its documented scope. |

The preview can use a documented interchange format for all families. Prioritize one real-format CloudTrail adapter with synthetic records shaped according to the vendor schema. Separate a schema-based fixture test from validation against an authorized native export. No vendor API is required to run the public demo.

### 4.3 Storage and migrations

Create migrations in dependency order. Add `organization_id` to every tenant-owned table. Add dataset scope to imported evidence and derived decisions. Use composite references or equivalent constraints so a tenant-owned record cannot point at evidence in another tenant.

| Migration | Tables or equivalent | Required constraints and tests |
|---|---|---|
| 001 | Organizations, users, memberships, integrations, datasets | Membership checked server-side. Test two users with overlapping display names. |
| 002 | Ingestion runs, checkpoints, source events, quarantine | Unique source identity per tenant, dataset and integration. A checkpoint advances only after durable writes. |
| 003 | Normalized events, coverage intervals, deployments | One normalization version per raw record and parser version. Index scoped event time, availability time, correlation IDs and resources. |
| 004 | Entities, observations, relationships, evidence references | Time-valid endpoints, candidate alternatives, matching fields, rule version and rationale. Preserve conflicting links. |
| 005 | Claims, claim revisions, findings, evidence links | Stable logical claim and finding IDs, versioned decisions, unique revision sequences and source references. |
| 006 | Cases, case items, notes, audit log, export metadata | Distinguish analyst records from computed conclusions. Record who changed what and when. |
| 007 | Published decisions and reviewer views | Pin queue entries to saved decisions. Exclude private notes, original bytes and unpublished experiments. |
| 008 | Evidence inspection, claim states and note metadata | Read only published observations and states. Limit source fields and scope every lookup to a workspace and saved decision. |
| 009 | Cited notes, paired handoff archives, restricted access audit | Preserve note revisions and both redacted formats. Restrict edits to authors, bind citations to the saved decision and audit access. |
| 010 | Account disable and session issuance | Invalidate sessions on disable and require a current active account when issuing new sessions. |

**Evidence integrity and repeats**

1. Preserve the original bytes or a protected immutable reference. Compute a SHA-256 digest over the captured bytes. Record source and ingestion metadata. Verify byte preservation independently of parsed JSON.
2. Prefer a reliable provider event ID. Otherwise derive a documented stable key from the scoped source, event time and immutable event fields. If distinct events could collide, flag uncertainty and keep both for review.
3. Same identity and same payload is a replay. Same identity and differing contents is a conflict to retain and inspect. Never overwrite the first raw record.
4. Separate duplicate deliveries from genuine retries. An operation with a different provider event ID can be a separate request for the same object. Report requests, distinct keys, denials and unknown outcomes independently.
5. Store parser corrections as new projections. Restrict raw evidence, log metadata only, define retention for raw and derived data, and document when an expired source can no longer be inspected. A digest at import does not establish who originally generated the evidence.

### 4.4 How a decision is computed

Implement a pure function with inputs equivalent to `evaluate(events, coverage, policy, cutoff, versions)`. The output contains claims, supporting and conflicting evidence, missing inputs, current findings and recommended checks. Persistence computes revisions separately.

1. **Scope first.** Restrict to the authenticated organization and selected dataset. Include only evidence and configuration available by the requested cutoff. Apply relationship validity at the event time using half-open intervals `[from, to)`.
2. **Preserve independent observations.** A firewall match, package exposure, runtime alert, API attempt, API success, client delivery and confirmed theft are separate facts or claims. Do not let the strongest claim propagate across the entire chain.
3. **Resolve the edge.** Record both counted rule matches and final allow or block. A blocked request cannot support this path. Preserve unrelated cloud activity. An allowed request needs a unique trusted gateway mapping before assigning an internal interaction.
4. **Resolve the application.** Bind the internal interaction to a recorded workload and SDK attempt. Check environment, service, deployment identity where available and relevant time bounds. One request may create several attempts. Evaluate each separately.
5. **Resolve the operation.** Join a nonempty SDK service request ID to the matching S3 service request ID. Check account, region, role or workload context, action, bucket/key and compatible time. Distinguish CloudTrail `eventID` from `requestID`. Use a documented configurable clock tolerance tested at its boundaries. Time and IP alone never complete the link.
6. **Handle ambiguity.** No candidates means missing evidence. More than one incompatible candidate means conflicting evidence. Keep alternatives and explain which attributes differ. Do not choose the nearest timestamp, last import or most frequent user.
7. **Assess impact.** Separate success, denial and unknown. Count distinct successful bucket/key pairs, report partial-transfer evidence separately and keep direct delivery unresolved without matching response evidence. A package advisory, AI usage, malicious intent or complete theft cannot be inferred from this chain.
8. **Apply policy.** For the lab, the summary route should never read statements. A supported unexpected success escalates for review. A denial is an attempted operation. An approved export needs its own valid scope. Independent source alerts keep their priority even if the web link fails.
9. **Revise selectively.** Compare the stable claim with its previous canonical content. Append only material changes. Store the old and new states, cutoff, reason, sorted evidence IDs, conflicting IDs, policy, parser and correlation versions. Never erase an analyst note, prior handoff or independent observation.
10. **Produce the next question.** Choose a specific missing record and time interval that could change the result. Example: request the gateway mapping for the edge event before asking for additional cloud data.

Use `supported`, `unresolved`, `conflicted` and `withdrawn` for claim status. A withdrawal is the recorded removal of earlier support. Expose the remaining conflict separately. Use the `confirmed`, `high`, `moderate`, `low` and `unknown` confidence vocabulary for relationships. Treat severity, confidence, claim status and analyst disposition as separate values. Never invent confidence percentages.

**Determinism.** Sort equivalent inputs by stable source keys for tie-breaking. Store a versioned configuration snapshot. Use the same logical cutoff and input set when comparing results. Reordering ingestion can change a live history of receipt, but identical simulated availability times must reproduce the same historical decisions. A historical query must not use a future finding, identity mapping, correction or coverage record.

### 4.5 API and UI contract

Use a versioned API and documented request and response schemas. The following paths are proposed application interfaces. The first imports use the CLI. Add upload endpoints only after validating bounded ingestion.

| Interface | Required behavior |
|---|---|
| `GET /health/ready` | Minimal readiness response. Never expose credentials, stack traces or tenant details. |
| `GET /api/v1/sources` | Health, last accepted input, rejected counts, lag, coverage and the last successful checkpoint. |
| `GET /api/v1/cases` | Authorized queue with pagination, priority, reason and update time. |
| `GET /api/v1/cases/{id}?as_of=...` | One consistent snapshot of claims, unresolved links, source coverage, evidence references and recommended checks. |
| `GET /api/v1/cases/{id}/timeline` | Stable cursor, time range, source filters, event or arrival order and same cutoff as the case. |
| `GET /api/v1/cases/{id}/history` | List eligible cutoff metadata and the selected analysis’s claims and own note count. Require `analysis_id`. |
| `GET /api/v1/evidence/{id}` | Require `case_id` and `analysis_id`. Normalized view and permitted redacted source fields. Restrict original evidence access separately. |
| `GET /api/v1/claims/{id}/revisions` | Require `case_id` and `analysis_id`. Show exactly which evidence changed the conclusion and what remained stable. |
| `GET /api/v1/cases/{id}/notes` | Read case notes and report history for an authorized analysis. Flag superseded versions. |
| `POST /api/v1/cases/{id}/notes` | Authenticated, validated plain-text note with evidence citations, assessment, actor and timestamp. Append revisions using `previous`. |
| `POST /api/v1/cases/{id}/exports` | Authorized, audited Markdown or JSON snapshot tied to a cutoff and rule versions. |

Prefer same-origin session authentication through an established library, restricted cookies, CSRF protections on mutations and explicit roles. Define reader, analyst and local administrator permissions. An authenticated identity never selects a workspace merely by supplying its ID. Scope queries, background work, caches, evidence references and downloads. Test every interface with a foreign object ID and a user whose membership has been removed.

## 5. Sixteen-week build sequence

Complete the weeks in order. Each week ends with something another person can inspect. The dates are targets. If a dependency fails, fix it or record the narrower support boundary before proceeding.

### Week 1 · Jan 4–10 · Scope and baseline · 10 h

- [x] Verify the offline fixture exercise and its regression tests.
- [x] Write the analyst brief in a single page. Include the question, affected service, expected route behavior, two plausible explanations and the evidence needed to distinguish them.
- [x] Prepare five interview prompts. Ask which evidence is hardest to obtain, how analysts currently join records, what causes false attribution, how they hand off a case and whether exports are allowed.
- [ ] Aim for feedback from five practitioners or instructors using only fictional examples. Track findings and open assumptions without names or private incident details. Continue with the prepared scenarios if volunteers are unavailable.
- [x] Draft a threat model covering the importer, database, browser, export, analyst roles, trust boundaries and scope of a malicious or malformed log record.

**Review record.** [Baseline](docs/baseline.md) · [Decision](docs/decisions/001-release-scope.md) · [Analyst brief](docs/analyst-brief.md) · [Interview guide](docs/reviewer-guide.md) · [Threat model](docs/threat-model.md). An independent AI reader checked the paired decision. Human reviews remain pending, so the prepared scenarios are in use.

**Pass when** a second reader can explain why W1 and W2 initially look identical, and why a successful cloud read still leaves customer delivery unresolved.

### Week 2 · Jan 11–17 · Fixtures and evaluation contract · 8 h

- [x] Write versioned manifest, event and expected-result schemas. Define accepted datetimes, nulls, reason codes, resource identities, configurable skew and the fictional policy.
- [x] Create fictional records for W1–W4 using opaque IDs. Include a deployment snapshot and a separately configured approved gateway. Keep the three original arrival cutoffs.
- [x] Describe W5–W10 in machine-readable answer files and add the harder cases incrementally in weeks 7–8. For W6 explicitly define the material contradiction that should revoke an earlier link.
- [x] Build a fixture validator for format, completeness, referential consistency and absence of answer labels. Document which fields must be validated against a vendor export.
- [x] Reserve one independently authored case until week 14. Give the author the schema and business policy without exposing the reference answers.

**Verification record.** [Contracts and schedule review](docs/fixture-contract.md) · [Generator](benchmarks/web/generate.py) · [Validator](benchmarks/web/validate.py) · [Answer files](benchmarks/web/expected/) · [Reference comparison](tests/reference.test.js). All four bundles reproduced exactly. Six additional cases have answer specifications only. A separate AI author received the input schemas and fictional policy and reserved a private Week 14 exercise.

**Pass when** a fresh run reproduces the same fixture bundle and changes only the intended field between W1 and W2 after aligning synthetic IDs. Review the schedule based on the actual data fields available.

### Week 3 · Jan 18–24 · Local stack and secure skeleton · 12 h

- [x] Create the backend package, migrations, frontend shell, Compose services and lockfiles. Add a non-secret `.env.example` and documented local setup for Windows and one other supported environment when verified.
- [x] Bind the user-facing service to loopback by default, use a private database network and keep test storage separate. Use generated local secrets. Document the transport boundary and require protected transport before any nonlocal pilot.
- [x] Implement readiness checks, migration 001, a local bootstrap command and membership lookup. Seed two synthetic organizations with different users and overlapping case labels.
- [x] Configure unit tests, linting, type checking and CI. Run the original nine tests as a separate regression job. Start a frontend build check even if the app is still a shell.
- [x] Exercise a cold boot, restart and unavailable database. Authentication fails closed. Only the minimal readiness route is public.

**Pass when** one documented setup runs the stack, migrations can run twice safely, the second tenant cannot read the first and CI can execute without cloud credentials.

**Verification record.** [Setup and recovery](docs/runbooks/local-lab.md) · [Migration 001](backend/migrations/versions/001_workspaces.py) · [Workflow results](https://github.com/lamezati-sudo/Cyber-Analyst/actions/runs/51720721003). Windows with Docker Desktop and Ubuntu CI both completed clean startup, repeated bootstrap, restart, database outage and recovery. Both accounts were denied access to the other workspace despite matching dataset IDs. Headless Chrome verified sign-in, the expected catalog and sign-out at 1280 and 375 pixels.

The public suites passed 21 fixture contract tests, 14 checkpoint comparisons, nine behavioral regressions, 11 PostgreSQL tests and four frontend tests. The original nine tests also ran separately on the development machine. The CI regression job exercises those scenarios using only public fixtures. Type checking, linting and the production frontend build passed. The browser currently displays a synthetic catalog. It cannot import evidence or deliver alerts.

**Schedule review.** The Week 3 allocation was 12 hours. About 20 minutes elapsed from initial package setup through automated verification in this assisted session. Keep the remaining 140 planned hours for weeks 4–16 and revisit the estimate after the first source adapters.

### Week 4 · Jan 25–31 · Evidence import and provenance · 12 h

- [x] Implement migrations 002–003 and the importer. Accept only approved file types within a chosen local bundle directory. Enforce file, record, nesting and batch limits. Reject unexpected paths.
- [x] Preserve protected raw evidence, digests and versioned projected fields. Restrict source access by organization and role.
- [x] Implement an import result with accepted, rejected, duplicate and conflicting counts. Return actionable errors without echoing sensitive input.
- [x] Handle interruption using transactional checkpoints. Quarantine malformed records with a safe reason and reference. Keep other supported sources available.
- [x] Add tests for duplicate input, changed contents under one identifier, interrupted import, offsets, missing IDs, oversized data, invalid JSON and cross-tenant ID collisions.

**Pass when** importing the same bundle twice yields no additional logical events and a restarted partial import converges on the same stored set as a clean import.

**Verification record.** [Migrations 002 and 003](backend/migrations/versions/) · [Input limits](backend/tests/test_bundle.py) · [PostgreSQL tests](backend/tests/test_import.py) · [CLI checks](scripts/check_import.py). All four synthetic bundles replayed without additional logical events. In a six-record import with batches of two, interruption after the fourth write rolled back the second batch. The checkpoint stayed at two. Resuming with a batch size of three produced the same source IDs, bytes, digests, timestamps and projected fields as a clean run. Changed content remained available in quarantine alongside the original.

The local run passed 39 backend tests, 21 contract tests, 23 public Node checks and four frontend tests. The CLI denied the reader access and verified restricted database grants. The original nine regressions passed separately. Only the synthetic interchange format has been exercised. An import digest cannot authenticate the producer.

**Schedule review.** Week 4 was allocated 12 hours. About eight minutes elapsed from writing the first boundary tests through the local upgrade and browser checks in this assisted session. The remaining estimate is 128 hours for weeks 5–16. Revisit this after the adapter work.

### Week 5 · Feb 1–7 · Source adapters and capability report · 12 h

- [x] Introduce a shared adapter interface with format identification, parsing, validation, normalization, raw reference, warnings and parser version. Keep detection decisions outside it.
- [x] Implement the prepared edge, gateway, SDK span, deployment, advisory, coverage and source-alert contracts. Preserve a final WAF disposition separately from individual rule actions.
- [x] Implement the scoped S3 event adapter. Test one synthetic native-format envelope with several records, a denial, an unknown result, missing optional fields and a separate management event. Document all provider-specific assumptions.
- [x] Compare fields with the linked official technical documentation. If an approved disposable lab export is available, check compatibility privately and publish only a synthetic equivalent and field-coverage report.
- [x] Expose source health as a CLI summary. Distinguish an unavailable source, an empty covered interval, unknown collection settings and an import failure.

**Pass when** W1–W4 load without hand-editing, every normalized record points back to its source, and the support table differentiates simulated, native-format tested and independently verified adapters. If the provider cannot supply a proposed field, narrow the claim immediately.

**Verification record.** [Adapter interface](backend/app/adapters.py) · [Capability report](docs/source-capabilities.md) · [Source health walkthrough](docs/runbooks/evidence-import.md#check-source-health) · [Field tests](backend/tests/test_adapters.py) · [Storage tests](backend/tests/test_import.py). All four v1 bundles imported unchanged and replayed without new observations. Inspection recovered each record's exact bytes. The synthetic CloudTrail file yielded three object data events and a separate management event. One data event was denied and two outcomes stayed unknown. No independent export was available. The lab makes no native success, delivery or incident attribution claim.

The local suites passed 65 backend tests, 21 fixture contracts, 23 public Node checks and four frontend tests. The nine original regressions ran separately. The CLI reported covered empty intervals, collection gaps, unknown settings and failed imports. Coverage-only deliveries and conflicting declarations were also tested.

**Schedule review.** Week 5 was allocated 12 hours. Approximately nine minutes elapsed between creating the new contracts and completing local CLI verification in this assisted session. Retain the 116 hours planned for weeks 6–16. Keep correlation limited to the simulated mappings until an approved capture verifies host identifiers, per-attempt SDK IDs and provider outcomes.

### Week 6 · Feb 8–14 · First complete investigation · 12 h

- [x] Add scoped identifier indexes and migration 004. Implement event-time lookup, as-of filtering and candidate matching as pure domain functions.
- [x] Build each link independently, starting with the SDK-to-S3 operation, then the gateway-to-application mapping, then the edge decision. Attach the matching fields, rule version, validity and reasons for rejected alternatives.
- [x] Add a CLI case summary with supported links, unresolved candidates, evidence references, known limits and next evidence. Use the route policy to explain the significance of an unexpected read.
- [x] Compare W1–W4 with the baseline evidence and expected outcomes. Repeat with randomized identifiers, new dates, different arrival orders and unrelated background records. Verify intermediate cutoffs as well as final output.

**Pass when** W1 and W2 differ only after decisive evidence arrives, W3 preserves independent cloud activity, and W4 counts an attempted operation without claiming access. Save the first end-to-end transcript.

**Verification record.** [Transcript](docs/evaluation/first-investigation.txt) · [Matching rules](backend/app/links.py) · [Assessment](backend/app/investigation.py) · [Migration 004](backend/migrations/versions/004_relationships.py) · [Database tests](backend/tests/test_cases.py) · [CLI comparison](scripts/check_cases.py). All 12 checkpoints matched the baseline evidence, required and forbidden claims and reasons. W1 and W2 had identical observations and decisions through 10:07 UTC. At 10:08 W1 supported one unexpected read. W2 retained the independent cloud read after an SDK identifier mismatch. W3 retained the cloud read after a block. W4 supported a denied attempt and zero observed successful reads.

Three seeded variations per case added 36 checkpoint comparisons with renamed identifiers, changed dates, shuffled inputs and unrelated cloud activity. Three additional arrival orders exercised intermediate visibility. Local checks passed 105 backend tests, 21 fixture contracts, 23 public Node checks and four frontend tests. The original nine private regressions passed separately. The web path is an evidence-based attribution within the simulated scope. Customer delivery and theft remain unresolved.

**Schedule review.** Week 6 was allocated 12 hours. Approximately 16 minutes elapsed between the migration implementation and local transcript verification in this assisted session. Keep 104 hours planned for weeks 7–16. Test material changes and conflicting mappings before expanding the case set.

### Week 7 · Feb 15–21 · Revisions and conflicting evidence · 12 h

- [x] Implement migration 005. Generate stable claims and append material changes. Keep prior snapshots reproducible after a replay or a change in rule version.
- [x] Build W6. Supply a trusted mapping, then a second equally authoritative mapping incompatible with it. Retain both candidates. Withdraw only the unsupported web link.
- [x] Add historical replay and a diff showing added, removed and unchanged claims. Preserve original notes and handoff snapshots. Distinguish viewing the past from rerunning the case with new rules.
- [x] Test blank joins, untrusted gateway, different accounts and environments, multiple attempts, clock boundaries, late delivery, reversals, repeated retries and superseded mappings.

**Pass when** the evidence cutoff recreates every W6 decision and the standalone S3 fact survives the withdrawal. Reprocessing identical input produces no new revisions.

**Verification record.** [W6 walkthrough](docs/runbooks/revisions.md) · [Recorded output](docs/evaluation/revisions.txt) · [Migration 005](backend/migrations/versions/005_revisions.py) · [Revision tests](backend/tests/test_revisions.py) · [CLI comparison](scripts/check_revisions.py). The seven synthetic observations produced six evidence cutoffs. At 10:08 UTC the gateway and SDK records supported a web attribution. At 10:09 two incompatible trusted mappings remained visible. The diff added one conflict, withdrew only the web attribution and preserved five claims including the successful S3 read. The earlier handoff and its note matched the saved decision. Repeating the analysis kept the revision count at 11.

All 114 backend tests passed, including concurrent retries, a backfilled record, changed rules and policy, supersession and restoration of support. The 12 original investigation checkpoints still matched. Local checks also passed 21 fixture tests, 23 public Node checks, nine private regressions and four frontend tests. The existing local lab upgraded from 004 to 005. The saved decision history starts with the new rule version.

**Schedule review.** Week 7 was allocated 12 hours. Approximately seven minutes elapsed from creating the schema to recording the local transcript in this assisted session. Keep 92 hours planned for weeks 8–16. Extend the same evidence and revision checks to independent alerts and coverage gaps.

### Week 8 · Feb 22–28 · Queue, coverage and policy · 12 h

- [x] Implement migration 006 and a small versioned rule catalog. Store each rule’s inputs, exclusions, priority, configuration and test cases.
- [x] Implement W5 and W7 so independent runtime and cloud alerts can open a case without WAF or vulnerability data. Include one cloud-first sequence.
- [x] Implement W8–W10 for legitimate export context, tenant overlap, an old build and unknown S3 coverage. Check coverage per resource, action and interval.
- [x] Group repeated deliveries under a stable case and rule key. Preserve original source alerts. Require evidence of shared activity before merging separate incidents. Record a local queue update only on a material transition.
- [x] Build a command that replays all ten cases and returns an error exit status when actual results differ from the answer key. Keep the scorer external to the engine.

**Pass when** the automated report includes all W cases, explicit failures and zero duplicate queue entries on an exact replay. A package finding by itself remains an exposure review.

**Verification record.** [Migration 006](backend/migrations/versions/006_queue.py) · [Catalog](backend/app/catalog_v1.py) · [Queue tests](backend/tests/test_queue.py) · [Scorer](scripts/score.py) · [Report](docs/evaluation/queue.txt) · [Walkthrough](docs/runbooks/queue.md). W1–W10 passed twice on fresh databases. Exact delivery replay produced zero additional queue entries in every case. W5 opened from runtime evidence. W7 opened before any edge observation. W8 preserved a high-priority review and applied the export ticket only in the authorized workspace. W9 kept a retired finding separate. W10 retained the unknown selector scope. A negative grader test verified an unsuccessful exit and explicit mismatch details.

All 127 backend tests passed. They include isolated catalog permissions, separate and shared activities, repeated concurrent reviews, scoped interval boundaries, late evidence and audit metadata. The existing lab upgraded from 005 to 006. Local checks also covered 23 root Python tests, 23 public Node checks, nine private regressions and four frontend tests.

**Schedule review.** Week 8 was allocated 12 hours. Approximately five minutes elapsed from creating the migration tables to recording the first ten-case report in this assisted session. Keep 80 hours planned for weeks 9–16. The queue currently runs in the CLI.

### Week 9 · Mar 1–7 · Investigation API and queue · 11 h

- [x] Implement the source, queue, snapshot and timeline interfaces in section 4.5. Return stable identifiers, explicit nulls, coverage, rule versions and typed reasons.
- [x] Add input validation, maximum page sizes, bounded time ranges, safe errors, basic rate limits and consistent authorization checks.
- [x] Render a queue with service, first signal, priority, disposition, changed claims and freshness. Add a source coverage panel with actionable warnings.
- [x] Test empty and delayed data, pagination without skips, API contract changes, blocked access and navigation between cases without stale tenant state.

**Pass when** an authenticated reviewer can select an incident from either web or cloud activity and inspect the same snapshot as the CLI.

**Verification record.** [Browser walkthrough and HTTP contract](docs/runbooks/review-api.md) · [Migration 007](backend/migrations/versions/007_review.py) · [API tests](backend/tests/test_review_api.py) · [CLI comparison](scripts/check_review.py) · [Browser checks](frontend/smoke.mjs). Authenticated web and cloud decisions matched CLI replay on decision IDs, evidence references, claims, counts, next checks and versions. The queue opens the decision of the selected update. The timeline pins that same analysis. The reader retained catalog access only. Checks covered revoked membership, unknown cases, an empty queue, delayed records, tied timestamps, cursor boundaries and a delayed response while switching cases.

Local checks passed 133 backend tests, 23 root Python tests, 23 public Node checks, nine private regressions and seven frontend tests. Chrome verified case navigation and account switching at 1280 and 375 pixels. The lab upgraded from 006 to 007 and the disposable service recovered from a simulated database outage. W1–W10 still produced zero replay additions.

**Schedule review.** Week 9 was allocated 11 hours. Approximately 13 minutes elapsed from creating the migration to the final local browser verification in this assisted session. Keep 69 hours planned for weeks 10–16. The browser currently shows the pinned event timeline. Week 10 adds analyst controls, evidence inspection and comparison.

### Week 10 · Mar 8–14 · Analyst case view · 11 h

- [x] Put the decision, supporting reason, unresolved impact and next evidence above the timeline. Show priority separately from confidence. Distinguish reported events, derived links and analyst notes with text labels.
- [x] Implement a timeline with event versus receipt order, source filters, visible timezone, cutoff selector and a reset to the latest snapshot. Show missing data without hiding observed events.
- [x] Add an evidence drawer with normalized fields, authorized redacted source fields, provenance and exact matching attributes. Add a revision comparison for W6.
- [x] Test the narrowest supported layout, keyboard navigation, loading and error states, long resource names and malicious-looking log text rendered inertly.

**Pass when** a reviewer can explain W1 versus W2 using only visible evidence, then show which claim W6 withdrew and why. Every evidence reference must resolve within its authorized scope.

**Verification record.** [Case walkthrough](docs/runbooks/review-api.md#reproduce-a-decision-in-the-browser) · [Migration 008](backend/migrations/versions/008_inspection.py) · [Inspection tests](backend/tests/test_inspection.py) · [Chrome checks](frontend/smoke.mjs). The displayed SDK and S3 request IDs matched in W1 and differed in W2. In W6 two gateway records assigned different interaction IDs to one edge request. At 10:09 UTC the web attribution was withdrawn while the cloud read remained supported. Returning to 10:08 hid the later record. All ten exercises resolved their evidence references and produced zero additional queue updates on replay.

Local checks passed 144 backend tests, 23 root Python tests, 23 public Node checks, nine private regressions and ten frontend tests. Chrome verified desktop and mobile navigation, session isolation, keyboard focus, a delayed response, error recovery and long markup-like text at 320 pixels. The existing lab upgraded from 007 to 008. CLI replay and the review API agreed. A disposable deployment recovered after database interruption.

**Schedule review.** Week 10 was allocated 11 hours. Approximately 12 minutes elapsed from creating the migration through the final disposable browser checks in this assisted session. Keep 58 hours planned for weeks 11–16. The browser shows only the current user’s note count. Note text and handoffs remain in the CLI.

### Week 11 · Mar 15–21 · Notes, exports and handoff · 10 h

- [x] Add authenticated analyst notes with author, timestamp and cited evidence. Keep analyst conclusions separate from computed claims. Append audit events for edits, access to restricted detail and exports.
- [x] Generate Markdown and JSON from one snapshot. Include scope, cutoff, supported activity, rejected alternatives, affected keys, denials, gaps, next checks, provenance and versions. Document input exclusions.
- [x] Enforce the redaction policy during serialization. Do not rely on hiding fields in the frontend. Make export rendering safe for untrusted text.
- [x] Verify a prior handoff remains reproducible after new evidence arrives. Mark superseded reports in the current case history. Compare browser, CLI and exports for semantic equality.

**Pass when** an independent reader can check every important statement against an evidence ID. Freeze feature work and reserve remaining weeks for quality and release.

**Verification record.** [Walkthrough and disclosure policy](docs/runbooks/handoffs.md) · [Synthetic report](docs/evaluation/handoff.md) · [Migration 009](backend/migrations/versions/009_handoffs.py) · [Database tests](backend/tests/test_handoff.py) · [CLI comparison](scripts/check_review.py) · [Browser checks](frontend/smoke.mjs). All ten scenarios matched their saved claims, evidence IDs, object counts and denials. The browser saved and revised a cited assessment at the 10:08 W6 cutoff. At 10:09 it marked the prior report superseded and reproduced the original bytes. The later report cites the collection gap and conflicting mappings. The CLI and HTTP routes returned equal JSON and identical Markdown bytes for web and cloud cases. Private note text and synthetic markers stayed outside downloads and stored report pairs.

Local checks passed 159 backend tests, 23 root Python tests, 23 public Node checks, nine private regressions and ten frontend tests. Chrome exercised downloads, account isolation and layouts at 320, 375 and 1280 pixels. The existing lab upgraded from 008 to 009. A disposable lab recovered after database interruption. These are automated synthetic checks. Independent reviewer feedback remains pending.

**Schedule review.** Week 11 was allocated 10 hours. Approximately 16 minutes elapsed from creating the migration through reviewing the final local test results in this assisted session. Keep 48 hours planned for weeks 12–16. Freeze preview features here and prioritize reliability, independent evaluation and release.

### Week 12 · Mar 22–28 · Security and reliability review · 11 h

- [x] Revisit the threat model and test each trust boundary in section 6. Use synthetic secret markers and overlapping object IDs in different tenants. Inspect logs, errors, exports and frontend build output.
- [x] Exercise unavailable storage, incomplete files, interrupted transactions, duplicate deliveries, malformed timestamps, disabled accounts and conflicting updates.
- [x] Check dependency inventory, lockfiles, configuration defaults, local secret handling and raw evidence retention. Verify application users cannot overwrite audit history.
- [x] Time a bounded import and case query on a documented laptop. Record event count, machine details, cold and warm timings, memory and errors. Investigate slow paths using measured evidence.

**Pass when** isolation, redaction and replay tests pass. Fix any data leak or unsupported positive assertion before inviting external evaluation.

**Verification record.** [Threat model and test map](docs/threat-model.md#verification-map) · [Security review and measurements](docs/evaluation/security-review.md) · [Migration 010](backend/migrations/versions/010_revoke_sessions.py) · [Isolation and race tests](backend/tests/test_boundaries.py) · [Runtime checks](scripts/check_boundaries.py). The local lab upgraded from 009 to 010. The disposable lab recovered after a database outage. Audit edits were denied. Synthetic markers stayed out of the tested errors, exports, logs and browser assets. Batching reduced SQL calls for the first 100-event case build from 389 to 92.

All 164 backend tests, 23 root Python tests, 23 public Node checks, nine private regressions and ten frontend tests passed locally. Chrome covered 320, 375 and 1280 pixel layouts. W1–W10 passed with zero replay additions. These are synthetic checks. Independent evaluation remains pending.

**Schedule review.** Week 12 was allocated 11 hours. About ten minutes elapsed from the initial review through the local checks in this assisted session. Keep 37 hours planned for weeks 13–16, including reviewer coordination.

### Week 13 · Mar 29–Apr 4 · Benchmark and release candidate · 11 h

- [x] Freeze the candidate's rule configuration and fixture versions. Record commit, runtime versions, seeds and test hardware.
- [x] Run W1–W10 and the comparison methods in section 6. Include repeated inputs, shuffled ordering and withheld evidence. Test both positive and negative examples.
- [x] Create `docs/evaluation/results.md` and a machine-readable report. Include denominators, failure examples, known unsupported fields and instructions to reproduce each result.
- [x] Prepare matched exercises, a scoring rubric and a short reviewer feedback form. Keep author notes and the answer key out of the reviewer materials.

**Pass when** a second clean run reproduces all deterministic outcomes. Report performance timings separately from correctness results.

**Verification record.** [Candidate manifest](docs/evaluation/candidate.json) · [Results](docs/evaluation/results.md) · [Machine-readable observations](docs/evaluation/results.json) · [Separate timings](docs/evaluation/timings.json). Two new test databases produced identical decisions across 22 fixed, 44 shuffled and four additional challenge checkpoints. The engine recovered 3/3 fixed positive attempts with 0/7 false links and no duplicate updates. The exact comparison tied the fixed result but linked a request after deployment evidence was removed. The temporal comparison produced five false links on the seven unsupported fixed pairs. The evaluator runs in CI.

### Week 14 · Apr 5–11 · Independent evaluation · 10 h

- [ ] Aim for six to ten volunteers if feasible. Include practitioners and instructors where available. Use the same basic briefing and fictional evidence for all reviewers.
- [ ] Alternate tool order and case assignment. Record time to a correct handoff, evidence inspected, missed facts, unsupported links and timeouts. Separate data preparation from investigation time.
- [x] Run at least one unseen variation from a reviewer if available. Record the initial outcome before changing rules. Obtain consent for any public attribution or quotation. **Technical exercise only.** The independent author was automated. No human-authored variation was available.
- [x] Turn each confirmed defect into a failing test, apply the smallest correction and rerun the suite. Label previously seen scenarios as regression cases after tuning.

**Pass when** findings and limitations are documented honestly. If reviewers are unavailable, publish technical test results only and mark human evaluation pending.

**Verification record.** [Facilitator protocol](docs/evaluation/review.md) · [Handout](docs/evaluation/reviewer-brief.md) · [Technical outcome](docs/evaluation/results.md#independent-technical-exercise). Both isolated exercises matched the source and manifest digests. The timeline and assisted lab showed six records per exercise. The private first run was saved before grading. Evidence sets matched at all three cutoffs. The [handoff guide](docs/runbooks/handoffs.md#keep-separate-operations-in-the-handoff) now addresses separate follow-ups where the engine suggests only one. The alert identity grading defect has a [regression test](tests/test_benchmark.py). No engine tuning followed disclosure. Retire the private variation from future blind evaluations.

**Human evaluation pending.** Zero volunteers and zero timed trials. The first two tasks remain open. Technical rehearsals and synthetic rows used by the tests do not count as human feedback. No public attribution or quotations.

### Week 15 · Apr 12–18 · Distribution and walkthrough · 8 h

- [x] Finalize the quickstart, setup troubleshooting, schema reference, support matrix, threat model, sample handoff and contribution guide.
- [x] Test the README from a fresh checkout with fresh volumes. Confirm a user needs no cloud account or real credentials. Include start, stop, restart and safe data-reset instructions.
- [x] Verify the offline command-line exercise from a fresh checkout. Verify the backend demonstration separately. Record the one-minute walkthrough in section 7.
- [x] Review repository contents and history for personal information, third-party data, secrets and generated output.
- [ ] Resolve distribution rights and license before publishing a licensed release. The project owner deferred this decision.

**Pass when** a clean install runs the demonstration using only documented instructions and the observed outputs match the published example.

**Verification record.** [Quickstart](README.md) · [Recovery and reset](docs/runbooks/local-lab.md) · [Schema](docs/schema-reference.md) · [Support matrix](docs/support-matrix.md) · [Walkthrough](docs/walkthrough.mp4). A clean candidate checkout ran both offline comparisons and the blocked and denied controls. Fresh credentials and an isolated Docker volume loaded six browser examples. Stop, restart, sign-in and the W6 correction passed. The downloaded Markdown matched the [sample](docs/evaluation/handoff.md) after normalizing only installation-specific UUIDs. The 60-second silent walkthrough uses synthetic records, captured browser views, the export and the benchmark. No provider credentials were needed.

**Distribution review.** The pre-update Git history contained 13 commits and 315 file versions. Checks covered paths, personal email and machine paths, credentials, local password values, raw captures and generated content. The intentional public outputs are synthetic fixtures, handoff examples, evaluation artifacts and the walkthrough. Software dependencies are installed from manifests. No license or release tag was added. Recheck rights and dependency notices before a licensed release.

**Schedule review.** Weeks 13–15 allocated 29 hours. The automated work and local verification took about eleven minutes in this assisted session. Keep the eight-hour Week 16 estimate separate from volunteer time and pending licensing.

### Week 16 · Apr 19–25 · Release review · 8 h

- [x] Rerun all checks against the exact candidate commit. Fix only blockers and rerun affected tests plus the complete acceptance suite.
- [x] Review every release item in section 7. Produce a versioned changelog, benchmark package, sample report, known limitations and rollback notes.
- [x] Prepare the local release candidate and proposed tag `v0.1.0`. Publish to GitHub and share externally only when the project owner chooses to release it.
- [x] Triage reviewer feedback. Preserve reproducible issues and schedule the next smallest milestone. Keep the graduation demonstration stable during exams.

**Pass when** the release record states what shipped, what was tested, what remains unverified and how to repeat the result.

**Verification record.** All six [GitHub Actions jobs](https://github.com/lamezati-sudo/Cyber-Analyst/actions/runs/51749390851) passed on [ffcfe41](https://github.com/lamezati-sudo/Cyber-Analyst/commit/ffcfe41d3f8a475042812e4381692b268d24e1c5). The [release review](docs/releases/0.1.0.md) links the [changelog](CHANGELOG.md), [sample report](docs/evaluation/handoff.md), evaluation and recovery steps. The acceptance run covered 164 backend tests, all 12 W1–W4 CLI checkpoints and W1–W4 and W6 in Chrome. The [restore rehearsal](docs/runbooks/recovery.md) matched all 33 non-session tables, archived report bytes and the API queue. The prior login cookie failed as required.

**Package checks.** The three local ZIPs rebuilt byte for byte. From separate extractions, all four offline commands ran, the lab retained all six analyses and nine queue entries across restarts (including three separate exposure reviews), and the benchmark scored 10/10 with no additional replay updates. Two clean benchmark runs reproduced the same result ID. The original lab remained online. The proposed tag is `v0.1.0`. No tag, GitHub Release or package upload was created.

**Review outcome.** No submitted issues, pull requests, review comments or completed human trials were available. The [remaining W2 usability issue](docs/releases/0.1.0.md#feedback-and-next-milestone) is scheduled for the first iteration after exams. The demonstration, rules and fixtures remain unchanged. Candidate preparation and verification took about 16 minutes of assisted session time against the eight-hour allocation. Licensing and volunteer evaluation remain pending.

## 6. Tests, benchmark and independent review

### W suite — required outcomes

Keep scenario IDs W1–W10 separate from event identifiers. Use namespaced fixture identifiers. Never use a case name, row position, human-readable label or expected outcome as a feature.

| ID | Decisive input | Required assertion | Regression to catch |
|---|---|---|---|
| W1 | Trusted late match, successful S3 request on an unexpected route | One linked read, one escalation, cited evidence | Claiming a complete download or exploit |
| W2 | SDK and S3 service request IDs differ | Application handled request, cloud link unsupported | Matching solely on role or time |
| W3 | Edge blocked request | Preserve separate cloud event | Treating a block as a successful path |
| W4 | Operation denied | Linked attempt, zero successful reads in the covered sample | Counting an event name as a success |
| W5 | Independent runtime alert and cloud activity without CVE | Case opens and gaps are visible | Inventing a zero-day cause |
| W6 | Later incompatible trusted mapping | Earlier support withdrawn, independent observations intact | Using the latest record as automatic truth |
| W7 | Cloud arrived first, no network coverage | Investigation starts from cloud evidence | Requiring an edge event |
| W8 | Approved export, duplicate delivery, two tenants | Context retained, one logical update, no data leakage | Silent closure or duplicate alerts |
| W9 | Advisory for a retired artifact | Exclude from current exposure | Matching by service name only |
| W10 | Bucket coverage unverified | Scope unknown, observed records still visible | Reporting zero based on silence |

### Test layers

| Layer | Run | Examples and required evidence |
|---|---|---|
| Unit and schema | Every change | Parser fixtures, null identifiers, skew limits, user versus service identity, deployment intervals and outcomes |
| Database and API | Every pull request | Migrations on clean database, replay, duplicate conflicts, tenant isolation, role changes, audit immutability and pagination |
| Security and privacy | Every pull request and release | Unauthorized reads and writes, fake trust fields, malformed inputs, sensitive marker leakage, unsafe rendering and export authorization |
| Browser | Before merge of workflow changes and release | W1–W4 and W6 walkthrough, keyboard use, cutoff changes, export and tenant switch |
| Benchmark | Engine changes and release | All ten web cases at every specified cutoff, plus randomized identifiers and order permutations |
| Packaging | Each candidate | Clean setup, cold start, restart with existing records, recovery procedure and sample output |

### Score the product without rewarding guesses

- **Unsupported link rate:** unsupported positive links divided by unsupported or ambiguous link opportunities. Publish both counts. Target zero unsupported positive links on the fixed challenge set.
- **Supported link recovery:** correctly resolved supported links divided by all resolvable positive links. Require every mandatory supported link in W1–W10. An engine that always returns unknown fails.
- **Impact accuracy:** compare exact sets of successful objects and separate denied and unknown operation counts. Count unsupported assertions about users, exploitation or theft independently.
- **Revision correctness:** verify the affected claim, cutoff, reason and supporting references. Require unchanged unrelated observations and reproducible prior snapshots.
- **Queue noise:** count duplicate queue updates during exact replay and incorrectly merged independent events. Target zero for the fixed suite.
- **Human result:** report matched case times, accuracy, incomplete cases, timeouts and sample size. Keep student results separate from practitioner results. Avoid a time-saving claim without a fair comparison.

Compare the proposed engine against a conservative exact-identifier baseline and a simple temporal grouping heuristic on identical synthetic inputs. Describe precisely what each can resolve. For human review, provide a searchable timeline with equal evidence access and equal preparation. Give reviewers the same questions about the edge decision, application action, cloud outcome, unresolved impact and next record. Have a second person grade handoffs without tool labels where feasible.

**Sample evaluator output contract.** Store run ID, commit, fixture version, policy version, seed, cutoff, expected and actual claim IDs, false links, missed links, duplicate updates, unresolved claims, citation failures and elapsed time. Report independent scenarios separately from repeated seeds. Mark unavailable denominators as unavailable. Release targets are goals until measured.

## 7. Release and portfolio checklist

### Local operator commands

Run from the repository root. Compose waits for PostgreSQL and runs migrations 001–010 and the synthetic workspace seed before starting the API. The second bootstrap checks that existing demo workspaces can be reused safely. See the [import guide](docs/runbooks/evidence-import.md), [investigation guide](docs/runbooks/investigation.md), [replay guide](docs/runbooks/revisions.md) and [queue guide](docs/runbooks/queue.md) for the interactive CLI.

```powershell
python scripts/setup_lab.py
docker compose --profile test config --quiet
python scripts/check_compose.py
docker compose up --build -d web
docker compose run --rm bootstrap
python scripts/check_stack.py
docker compose --profile test run --build --rm test
docker compose --profile test stop
```

The test service uses a separate ephemeral database. CI runs the frontend checks and the browser smoke test. Run `python scripts/score.py --check` for the ten investigations and transcript comparison. Keep secrets out of CI logs.

### Release checklist

- [x] Start from the exact candidate commit and clean test volumes. Verify initial install, safe restart, duplicate import and teardown without deleting unrelated data.
- [x] Record the offline exercise and backend workflow as separate deliverables. The candidate retains the verified demonstration and UI. Recheck both before tagging any later build.
- [x] Include a support matrix with **synthetic only**, **native format tested**, **authorized lab verified** or **unsupported** for each source. Describe missing configuration, licensing and possible costs for later live connectors.
- [x] Include the evaluation method, actual results, known failure cases, CI status, one redacted report and a short architecture decision explaining why IP and time are insufficient.
- [x] Include `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, a changelog and issue templates requesting synthetic reproductions only. The Week 15 licensing decision remains open. Include `LICENSE` only after the owner chooses one.
- [x] Review configuration defaults, dependency notices, repository history and sample files. Keep private captures, identity mappings, reviewer identities, secrets and contact information out of the public package.
- [x] Record the last known good tag, compatible schema version, backup procedure and restore test. If release verification fails, revert to a compatible known state using tested procedures and preserve evidence.
- [x] Provide separate issue categories for incorrect attribution, parser gaps, lost evidence, duplicate findings and usability. Add a regression fixture for every corrected decision error.

### One-minute demonstration

| Time | Show | Point to make |
|---|---|---|
| 0–10 s | W1 and W2 at the cloud checkpoint | Same timing and role, insufficient evidence |
| 10–25 s | Reveal the gateway and SDK records | Explain the trusted mapping and the service request ID |
| 25–38 s | Compare the different result for W2 | Show why an independent read stays separate |
| 38–50 s | Replay W6 | Withdraw one claim while preserving the underlying read |
| 50–60 s | Open the handoff and test report | Show how another reviewer can verify the result |

For GitHub, lead with the question, runnable demo, sample handoff and limitations. For LinkedIn, invite reviewers to explain what evidence would change their conclusion. Share a real failure and correction when one exists. Track independent runs, useful issues and contributed cases alongside engagement. For interviews, prepare to explain the difficult join, a tradeoff, a defect, the test that caught it and your own contributions. Do not promise prevention, seniority or guaranteed hiring.

## 8. Full lab MVP

Begin after the preview is reproducible. Re-estimate by milestone based on semester results and availability of authorized fixtures. This work is outside the 170-hour estimate. Keep W1–W10 green throughout. Use the M1–M5 milestones below for the full lab.

### M1 · Cloud identity and historical context

- [x] Add read-only CloudTrail management and STS ingestion alongside S3 data events. Keep service credentials and session tokens out of routine views, exports and logs.
- [x] Add Entra sign-ins and directory audit exports. Define a separate historical identity mapping source scoped by issuer, subject, directory tenant, validity interval and authority. Verify the supported federation path with current official documentation.
- [x] Match temporary credential identifiers only where present and validated, with role-owning account, issuance time, expiration and session context. Keep the issuing account separate from the human operator, exact sign-in and endpoint.
- [x] Add bounded S3 policy snapshots and role trust evidence with effective dates. Clearly label unsupported policy features and incomplete history.
- [x] Implement P01–P09. The two identical visible bundles receive the same unknown answer. Later evidence can support, conflict with and restore an account mapping without changing S3 observations.

**Exit demonstration.** Reproduce the 02:18, 02:23, 02:31 and 02:35 handoffs. Preserve the earlier decisions and explain the authoritative tie-breaker.

**Verification record.** Run `python -m backend.identity` for the [four handoffs](docs/evaluation/identity-handoffs.md) and `python -m benchmarks.identity.score` for the nine controls. The two identical inputs returned the same unresolved decision. The 02:12 issuance arrived at 02:23. M1 supported Ben's account, M2 forced withdrawal at 02:31 and issuer audit A1 explicitly confirmed M1 and superseded M2 at 02:35. Every revision preserved 24 distinct successful keys and four denials. The operator, endpoint, exact sign-in, effective permissions and completed delivery remain unknown.

**Storage and limits.** The [authenticated check](scripts/check_identity.py) saved 38 observations and four revisions, denied the reader, reproduced the earlier handoffs after the correction and added no duplicate observations on replay. [Source contracts and official references](docs/runbooks/cloud-identity.md) cover the direct SAML path, synthetic outcome attestations and partial policy history. M1 uses a CLI and pinned fictional exports. The Sources page shows all seven identity feed counts. A regression check verifies that the browser can still load the source list after archival. The existing web decisions and their ten cases remain separate. No live provider account or authorized tenant export was used.

### M2 · Network and endpoint evidence

- [x] Add Zeek connection and DNS JSON, optional DHCP observations and sensor coverage. Support file checkpoints, rotation and multiple observations per device.
- [x] Add Windows Sysmon process creation, enabled network connection and relevant file-creation exports. Preserve process GUID, endpoint ID, parent relationship and original provider fields when available.
- [x] Apply time-bounded leases and inventory mappings. Test reassignment, shared egress, VPN, proxy, shared host, clock skew, missing network events and unresolved device ownership.
- [x] Correlate a local process with a compatible network flow only with sufficient device, timing, address, port, direction and protocol context. Count two views of the same flow as corroboration. Keep the cloud branch separate unless independently linked.
- [x] Implement P14 and add focused tests for an endpoint that merely shares a public address with an unrelated cloud session.

**Exit demonstration.** Show the matching process and network activity and explain why the same records cannot by themselves establish which person operated the cloud credential.

**Verification record.** Run `python -m backend.endpoint` to reproduce the [02:23 handoff](docs/evaluation/endpoint-handoff.md). The [P14 scorer](benchmarks/endpoint/score.py) checks the whole cloud result against independent P03 evidence. Sysmon and Zeek saw one outbound connection 400 ms apart. Asha is the laptop's listed owner. Ben's account remains supported at issuance, with 24 distinct successful keys and four denials. The person, device behind the cloud requests and completed delivery remain unknown.

**Storage and limits.** The [archive check](scripts/check_endpoint.py) stopped after seven rows, withheld the unfinished handoff and resumed with three new records and one duplicate. Replay preserved the two saved cutoffs. The reader could not save or retrieve them. [Source tests](tests/test_endpoint_sources.py) and [correlation controls](tests/test_endpoint.py) exercise missing coverage, ambiguity, rotation and changes to the match. The [runbook](docs/runbooks/endpoint.md) documents the synthetic exports, scope and commands. Only feed counts and delivery health appear in the browser. The decisions are available through the CLI.

### M3 · Five rules and identity benchmark

Implement the original rules behind one versioned interface. Require a positive fixture, negative fixture, incomplete-data fixture and duplicate replay test for every rule. Save the configuration and exact supporting IDs.

| Rule | Engineering task | Boundary test |
|---|---|---|
| R1 · Unusual time | Model expected activity windows in the configured timezone with UTC storage | Legitimate night shift, overnight window and daylight-saving transitions |
| R2 · Burst reads | Count distinct successful bucket/key pairs per supported credential within a configurable rolling event-time window | Check 19, 20 and 21 keys at the sample threshold of 20 in 10 minutes. Exclude denials, unknowns and duplicate deliveries. |
| R3 · Process sequence | Evaluate a configured parent-child relationship against existing endpoint logs | Approved administrative activity and missing parent record |
| R4 · Process to flow | Explain which process and connection attributes matched | Shared address or conflicting hosts must weaken or prevent linkage |
| R5 · Related signals | Group only sufficiently linked independent signals into a review candidate | Unrelated concurrent alerts, duplicated evidence and missing sources |

- [x] Complete P10–P13 and P15–P18. Check retries, denial-only activity, absent bucket coverage, approved export, isolation, order permutations, partial retrieval and ambiguous outcomes.
- [x] Verify P10 counts 30 unique requests, 26 successes, 24 distinct successful keys and four denials. P12 keeps known issuance but unknown object coverage. P18 separates 19 successful keys, four denials and five unknowns.
- [x] Verify all 18 P scenarios with inputs generated separately from labels. Add scoped identifier randomization and repeat P16 with the ten specified seeds.

**Exit demonstration.** Explain a correct burst alert on a legitimate export without turning it into a compromise assertion. Publish the complete rule and test matrix.

**Verification record.** The [rule and test matrix](docs/runbooks/detections.md) links the configuration, tests, scorer and [recorded results](docs/evaluation/detection-results.json). Run `python -m benchmarks.detection.demo` to inspect P13. Ticket J1 fits all 24 successful keys. Keep the burst and investigate four denials separately. The approval leaves compromise and transfer unproven.

- [x] R1 through R5 passed positive, negative, incomplete and duplicate controls. The rule tests cover overnight shifts, daylight-saving changes, 19/20/21 keys, relationship conflicts and independent signals.
- [x] The scorer reproduced 18 base cases, 36 scoped identifier variants, 54 duplicate replays and 90 cutoff comparisons. The plan gives ten seeds without numeric values. P16 uses 0 through 9.
- [x] P15 reused dataset and analysis IDs in two workspaces. PostgreSQL, authenticated HTTP and browser checks verified counts, search, exact lookup and JSON download. A saw 35 records and no T1. B saw 36 including T1.

### M4 · Multi-source investigations and case ownership

- [x] Support investigation start by IP and time, device, account, source event, alert or cloud resource. Add indexed pivots and preserve time filters between views.
- [x] Complete the overview, integration health, entity detail, timeline, evidence panel and relationship graph. Every edge opens its supporting records, confidence, validity and conflicts.
- [x] Add case title, description, severity, owner, team assignment, status, conclusions, next steps, notes, evidence references and append-only application audit history.
- [x] Implement the original fictional-company demonstration end to end with safe synthetic events. Include a routine late-night or approved business activity that never becomes a confirmed compromise by default.

**Exit demonstration.** Another analyst can take over a case, reproduce the previous analyst's reasoning and identify unresolved questions without private instructions.

**Verification record.** The [NovaBank handoff](docs/runbooks/investigations.md) reproduces 49 unique observations and 14 relationships. Migration 011 introduces the scoped index, immutable projection and case journal. The [offline controls](tests/test_investigations.py), [database and HTTP checks](scripts/check_investigations.py) and [browser exercise](frontend/investigations-smoke.mjs) verify six pivots, time bounds, missing and conflicting links, evidence inspection, two analysts, prior revisions and mobile layout. [P15](scripts/check_detections.py) also checks the new index with colliding workspace identifiers. The approved P13 export retains its burst and four denials.

**Limits and estimate.** This is an automated handoff in a synthetic lab. The operator, device behind the cloud requests, effective access and completed transfer remain unresolved. About 12 minutes of assisted implementation and local checks preceded the final packaging and remote checks. No M4 coding hours remain scheduled. M5 still needs a separate estimate after inventorying its 32 acceptance checks.

### M5 · Verify all 32 original acceptance checks

Create `docs/acceptance/full-mvp.md` with one row per check across the five groups below. Include check ID, exact requirement, automated test or manual procedure, artifact location, commit, result and limitation. Reconcile the counts below before tagging the full lab.

| Group | Checks | Minimum evidence to attach |
|---|---:|---|
| Ingestion | 7 | Four adapter runs, raw and normalized evidence, health and replay proof |
| Correlation | 6 | Time-bound device attribution, ambiguity, endpoint and identity links, cloud session and evidence rationale |
| Investigation | 6 | Starting pivots, timeline, source inspection, permission separation, missing telemetry and case history |
| Detection | 7 | Five rules, positive and negative fixtures, repeatability |
| Security and quality | 6 | Secrets review, tenant isolation, time, API protections, tests and clean setup |
| **Total** | **32** | All checked against the same candidate |

Do not describe fixture support as live collection. If a connector is limited to exports, document that limitation against the source contract and its acceptance method. Keep partial implementations explicitly open. Demonstrate the M4 case in addition to the checklist.

**Verification record.** The [acceptance matrix](docs/acceptance/full-mvp.md) and [aggregate evidence](docs/acceptance/lab-evidence.json) use product commit `82cee9a83278933609bb9c544492fd9b36416540` with migration 011. The verification changes add tests and documentation only.

- [x] Ingestion — 7/7. Four fixture adapters, 48 verified raw and normalized pairs, replay counts and source health.
- [x] Correlation — 6/6. Time-bound devices, ambiguity, endpoint and account evidence, cloud sessions and inspectable links.
- [x] Investigation — 6/6. Six indexed starting points, 49 chronological events from 14 feeds, permission context, missing telemetry and two case revisions.
- [x] Detection — 7/7. Positive, negative, incomplete and duplicate controls across all five rules. All 71 finding references resolved.
- [x] Security and quality — 6/6. Source and asset review, workspace collisions, UTC checks, API limits, automated tests and fresh installation.
- [x] Demonstrate M4 and reconcile the total. The incoming analyst reproduced the saved search, inspected citations and updated the assigned case in Chrome. All 32 checks passed at the fixture scope.

**Schedule review.** About seven minutes of assisted local checks and evidence preparation preceded final packaging and remote verification. No M5 implementation hours remain. Human evaluation, the W2 usability follow-up and license selection remain separate. No live connector, real-data pilot or release is authorized by this milestone.

### W2 follow-up · Separate the two open questions

**Scope.** The [release review](docs/releases/0.1.0.md#feedback-and-next-milestone) identified a workflow gap. An analyst could investigate a successful read and forget to request the original SDK attempt’s outcome. A later denial must leave any unrelated success open for attribution. This iteration changes the saved decision view only. No migration, rule, policy or report format changes.

- [x] Add a regression before implementing the checklist. Cover missing evidence, mismatched identifiers, duplicate candidates and supported results in [frontend tests](frontend/src/follow-up.test.ts).
- [x] Add a [separate public control](fixtures/followup/098ca9453c28edab/) with distinct fictional identifiers and a denial available at 10:09 UTC. Keep the W1–W10 inputs frozen.
- [x] Show both evidence requests at 10:08. Link each question to its own record. Reset temporary marks on cutoff changes. Verify that only the read remains open at 10:09.
- [x] Verify both saved handoff formats byte for byte and rule out extra escalations and duplicate queue updates on review and replay.
- [x] Repeat the W1–W10 queue checks and the release benchmark. The saved results matched across 33 synthetic cases and 70 checkpoints. The new control is scored separately.
- [x] Run the deployed browser regression and repeat acceptance checks. Document the outcome and include a request for independent feedback in the README.
- [ ] Observe an independent reviewer explaining the identifiers and next records without coaching. Record consented, non-identifying findings before expanding scope.

**Verification.** Chrome at 375 pixels opened each cited record by keyboard and restored focus. W2 retained its two queue entries. The control’s single case moved from coverage review to an observed operation once. Replaying both cutoffs left the queue unchanged, preserved both earlier JSON and Markdown downloads byte for byte and produced zero escalations. [Checklist and answer guide](docs/runbooks/handoffs.md#verify-the-w2-checklist) · [Browser exercise](docs/evaluation/w2-review.md) · [Integration check](scripts/check_followup.py) · [Input manifest](docs/evaluation/w2-inputs.json).

**Schedule and limits.** About ten minutes of assisted implementation and local checks preceded packaging and remote verification. No further coding is scheduled for this iteration. Allow ten minutes per independent walkthrough plus setup and debrief. The 14 frontend tests, 164 backend tests, browser regression and 32-check acceptance matrix passed locally. These checks establish behavior on fictional data. They do not measure analyst accuracy or speed.

## 9. Pilot and longer-term development

After the full lab, choose work based on measured analyst needs. Keep production safeguards in every stage. A pilot using real data requires prior authorization, a documented purpose, privacy and retention review, access controls, protected transport and storage, tested recovery and a named operator. Use dedicated approved accounts. No pilot is authorized by this plan.

| Stage | Sequence | Evidence required to proceed |
|---|---|---|
| Read-only pilot | Choose one authorized source, validate permissions and cost, run a small backfill, then checkpointed incremental imports with rate-limit handling and per-source failure isolation. Start in observation mode. | Reconcile sample records with the source. Measure lag, gaps, duplicates and analyst acceptance. Demonstrate stop, credential revocation and restore. |
| 2 · Identity and access | Add historical memberships, role changes, application and workload identities, then supported permission evidence by provider. | Time-specific policy fixtures, conflicting histories, no unsupported effective-permission claims. |
| 3 · Network and endpoint | Prioritize one requested Linux workload, EDR, VPN or network inventory export. Validate placement, coverage and reassignment. | Show a previously unresolved attribution improved without increasing false links. |
| 4 · Detection and response workflow | Add reviewed rule change history, queue ownership, ticket integration, deduplication and approved redacted notifications. | Measured alert accuracy, delivery retries, duplicate suppression, documented escalation and ownership. |
| 5 · Optional AI assistance | Retrieve authorized structured evidence, cite every factual statement, disclose gaps and evaluate abstention. Keep deterministic decisions independent. | Tests for unsupported claims, untrusted log text and cross-tenant access. Disable assistance without losing investigation functionality. |
| 6 · Separately approved response | Design separate action permissions, explicit confirmation, preview, audit, idempotency and rollback. Keep all actions disabled during investigation releases. | Approved scope, non-production validation, operator training and recovery rehearsal before any action integration. |
| 7 · Enterprise readiness | Validate tenant isolation at scale, SSO, key rotation, retention, backup, disaster recovery, monitoring, connector lifecycle and support. | Independent review, capacity report, tested recovery objectives, incident runbook and explicit production sign-off. |

**Pilot rollback.** Stop new collection and external notifications, preserve authorized evidence and audit history, revoke the pilot credential, reconcile the last checkpoint, restore a compatible snapshot if needed and document the incident. Resume only after the source of failure is verified and affected decisions have been reassessed.

## 10. How to run each work session

1. Pick the first unchecked task whose dependencies have passed. Read the relevant source section and inspect current files before editing.
2. State the expected analyst-visible behavior and one failure case. Write a failing test or a concrete manual check before implementing it.
3. Make the smallest change that satisfies that behavior. Keep migrations, fixtures, tests and documentation together. Do not pull optional later-stage work into a blocked milestone.
4. Run focused checks, the relevant regression suite and the existing exercise tests. Inspect the diff for sensitive data and unplanned changes.
5. Record the outcome using the template below. Check a box only when its exit evidence exists. Recalculate remaining hours and note the next smallest task.

```text
Milestone and task
Behavior demonstrated
Files and migrations changed
Tests run and results
Evidence or report location
Known limitations and unfinished checks
Time spent and revised estimate
Next smallest task
```

**Next implementation assignment.** Use the [short W2 exercise](docs/evaluation/w2-review.md) with an independent reviewer when one is available. Check whether they distinguish the two identifiers, request each missing record and keep the separate success open after the denial. Keep this informal feedback separate from the timed volunteer evaluation. Licensing remains open. Do not tag a release without the owner's decision.
