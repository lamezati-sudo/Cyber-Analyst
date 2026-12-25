# Threat model · Local investigation preview

**Scope** · NovaBank Lab and Harbor Lab use synthetic evidence on one trusted computer. The [workspace runbook](runbooks/local-lab.md) documents sessions, membership and network boundaries. The [import guide](runbooks/evidence-import.md) covers file limits, original bytes, role restrictions and transaction recovery. The standalone fixture exercise remains public. The [security review](evaluation/security-review.md) records the checks and their limits. See [private reporting](../SECURITY.md) for a suspected failure, [source support](support-matrix.md) for parser boundaries and the [sample handoff](evaluation/handoff.md) for the export surface.

## What needs protection

- **Confidentiality.** Raw evidence, user identifiers, cloud object names, analyst notes, credentials and retained exports may contain sensitive information. Keep public exercises synthetic.
- **Integrity.** Investigators must distinguish source observations, inferred links, human notes and revisions. Every important claim needs retrievable supporting or conflicting evidence at the stated cutoff.
- **Availability.** A malformed bundle, interrupted import or unavailable source must leave existing evidence and independent sources readable.
- **Evaluation integrity.** Expected outcomes and held-out records belong outside runtime inputs. A correct grade requires that the engine could reach the result from visible evidence alone.

## Actors and trust boundaries

Assume an input producer can supply arbitrary strings, identifiers, timestamps, repeated records and inconsistent metadata. An authenticated user may request another tenant's case or revisit a link after membership changes. A legitimate analyst may make an incorrect inference or accidentally publish restricted data. A compromised local administrator or operating system can defeat the lab's storage controls. Address those risks separately before any operational deployment.

~~~text
Synthetic bundle -> local importer -> protected raw store and quarantine
                         |                       |
Approved source config --+-> normalized records and coverage
                                        |
                           time-scoped decision engine
                                        |
Authenticated analyst -> case API -> browser and authorized handoff
                              |
                      restricted audit history
~~~

The file, parser, evidence store, decision engine, API, browser and exported report cross distinct trust boundaries. Source configuration and organization membership come from the operator and authenticated context. A file cannot authorize its own source. The browser receives only fields approved for that user's role.

| Role | Permitted in own organization | Restrictions |
|---|---|---|
| Reader | List the workspace catalog | No investigation queue, evidence, note, archive, import or export access |
| Analyst or admin membership | Read investigations, add notes, revise own notes, export redacted reports. Both roles can authenticate to the importer, inspect raw bytes with an audited CLI request and replay private case records. | No raw editing, audit rewriting or membership management through the UI. Treat both roles as trusted with original data. |
| Host or Docker operator | Configure sources, run bootstrap, manage users and retention | Trusted with all workspaces, local credentials and volumes. Database owners can bypass service grants. |
| Importer service | Read mounted inputs, write observations, checkpoints, decisions, queue updates and reports under the authenticated CLI workflow | Read-only input mounts. No user management or audit edits. Database credentials span workspaces. |
| Evaluation runner | Compare exported results with isolated expected outcomes after analysis | No authority to supply answers to the decision engine |

The API and CLI enforce tenant membership in application code. PostgreSQL limits table and column access by service role. The shared database has no per-user row isolation against a compromised service. Disabling a user revokes existing sessions in [migration 010](../backend/migrations/versions/010_revoke_sessions.py). Membership changes apply on the next access. Neither measure retracts an already displayed page or downloaded report.

## Risks, controls and acceptance probes

Use tiny fictional fixtures and harmless markers for all checks. Tests should capture a reproducible result without copying restricted fields into error messages or reports.

| ID and component | Failure to prevent | Control or release requirement | Verification |
|---|---|---|---|
| T01 · Importer | A bundle selects an external file, exhausts local resources or breaks other input streams. | Bound the input root, file types, bytes, nesting, row counts and batch size. Reject unexpected paths and links. Use safe parsing and scoped quarantine. | Check a disallowed path, an oversized synthetic row and invalid JSON. Confirm valid neighboring input still processes and the error contains no record body. |
| T02 · Source identity | An imported trust flag, address, client trace header or fabricated identifier creates an unsupported link. | Require an operator-approved producer and unique mapping. Check account, environment, time, resource and operation. Reject empty keys. | Change the producer, duplicate the mapping with a different interaction or remove the identifier. The cloud fact survives and attribution remains unresolved. |
| T03 · Storage and API | A reused ID reveals evidence or counts from a different organization or case. | Bind queries, references, jobs, caches and export permissions to authenticated membership and dataset. Use scoped database references. Recheck access on every request. | Create two organizations with colliding identifiers. Check direct detail, search, queue counts, downloads and revoked access. No foreign fields or counts may appear. |
| T04 · Integrity and audit | A replay, correction or analyst note silently changes the source or an earlier report. | Preserve raw bytes or protected references, import digests and parser versions. Separate analyst notes, derived revisions and audited exports. Restrict write paths. | Replay identical input and then submit conflicting content under the same ID. Verify the first source, prior cutoff and old export remain distinguishable and reproducible. |
| T05 · Timeline | Future evidence, missing coverage or a policy for the wrong build produces false certainty. | Filter records by availability and validity. Version policy and deployments. Require scope-specific coverage for negative claims. | Recompute a prior cutoff after a late record. Replace the deployment interval or remove coverage. Preserve the earlier decision and distinguish unknown from zero. |
| T06 · Browser | Log text, case notes or a forged state-changing request executes an unintended action. | Render evidence as inert text, validate updates on the server and use same-origin sessions with CSRF protection. Restrict the service to loopback during the lab. | Display a synthetic string containing markup. Confirm it stays text. Reject updates from a reader and mutations missing required request protections. |
| T07 · Reports and logs | Private fields reach a handoff, debug log, build artifact or repository. | Allowlist export fields server-side. Escape Markdown and safe-render previews. Exclude request bodies, cookies, tokens, query strings and session secrets. Restrict downloads and record export activity. | Place harmless markers in excluded fields and trigger successful and failed requests. Inspect JSON, Markdown, diagnostics and generated assets for markers. |
| T08 · Reliability | An interrupted import advances a checkpoint, duplicates a finding or hides a source gap. | Commit source records and progress atomically. Deduplicate delivery separately from distinct SDK attempts. Surface failed source health. | Stop a test import between batches, resume and compare with a clean run. Verify identical logical events and queue counts with independent alerts retained. |
| T09 · Evaluation | A case name, expected-result file or hidden label supplies the decision. | Keep scoring files separate from runtime inputs. Validate input field sets. Use fresh IDs and hold one independent exercise until the rules are frozen. | Run without the scorer mounted. Rename opaque records consistently and reorder deliveries while preserving availability. Compare claims after aligning references. |

## Verification map

| Boundary | Regression evidence |
|---|---|
| T01 | [Bundle bounds and links](../backend/tests/test_bundle.py#L35) and [incomplete deliveries](../backend/tests/test_boundaries.py#L156) exercise file selection, parser limits and missing input. |
| T02 | [Source trust](../backend/tests/test_adapters.py#L83) and [conflicting links](../backend/tests/test_links.py#L55) keep contradictory mappings separate from independent observations. |
| T03 | [Colliding IDs](../backend/tests/test_boundaries.py#L30) check different outcomes behind the same evidence reference. [Session revocation](../backend/tests/test_boundaries.py#L117) covers reactivation. |
| T04 | [Runtime grants](../scripts/check_boundaries.py#L29), [conflicting deliveries](../backend/tests/test_import.py#L72) and [archived reports](../backend/tests/test_handoff.py#L48) exercise history protection. |
| T05 | [Backfills](../backend/tests/test_revisions.py#L105) and [coverage](../backend/tests/test_import.py#L327) separate earlier decisions, later evidence and unknown scope. |
| T06 | [Exact-origin requests](../backend/tests/test_workspaces.py#L94), [author checks](../backend/tests/test_handoff.py#L249) and [browser rendering](../frontend/smoke.mjs#L211) cover writes and inert text. |
| T07 | [Source marker](../backend/tests/test_handoff.py#L276) checks stored bytes. [Deployment checks](../scripts/check_boundaries.py#L80) trace a private note and inspect errors, downloads, assets and logs. |
| T08 | [Interrupted imports](../backend/tests/test_import.py#L180), [note rollback and races](../backend/tests/test_boundaries.py#L163) and [database recovery](../scripts/check_stack.py) cover failure and retry. |
| T09 | [Mount checks](../scripts/check_compose.py#L61), [renaming and shuffling](../backend/tests/test_cases.py#L28) and the [separate scorer](../scripts/score.py) test evaluation isolation. Independent review is pending. |

## Release conditions and residual risks

Treat cross-tenant disclosure, a sensitive marker in ordinary output, a false supported attribution or a silently changed prior handoff as release blockers. Record the failing test, correct it, rerun the affected path and repeat the release suite. Preserve the original result for review.

An import digest establishes a comparison point for captured bytes. A compromised source may already have supplied false information. Missing records, clock uncertainty and shared credentials can leave attribution open. An authorized reviewer can still copy a downloaded report. Limit retention, record access, communicate gaps and keep the lab isolated. Before any real-data pilot, review authorization, data handling, retention, transport, recovery and operator responsibilities under the [implementation plan](../IMPLEMENTATION_PLAN.md).
