# Threat model · Local investigation preview

**Scope** · NovaBank Lab and Harbor Lab use synthetic evidence on one trusted computer. The [workspace runbook](runbooks/local-lab.md) documents sessions, membership and network boundaries. The [import guide](runbooks/evidence-import.md) covers file limits, original bytes, role restrictions and transaction recovery. The standalone fixture exercise remains public. The checklist also describes future controls for investigation replay and sharing.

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
| Reader | Review cases and redacted evidence | No mutation, original evidence, export or configuration changes |
| Analyst | Reader access, notes, case decisions and authorized redacted exports | No source trust changes, raw edits or audit rewrites |
| Local administrator | Enroll users, manage approved sources and control retention | Original evidence access requires a distinct audited permission. No silent revision of findings. |
| Import job | Write approved source records and checkpoints for a bound dataset | No analyst decisions, membership changes or arbitrary host file access |
| Evaluation runner | Compare exported results with isolated expected outcomes after analysis | No authority to supply answers to the decision engine |

## Risks, controls and acceptance probes

Use tiny fictional fixtures and harmless markers for all checks. Tests should capture a reproducible result without copying restricted fields into error messages or reports.

| ID and component | Failure to prevent | Planned protection | Verification |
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

## Release conditions and residual risks

Treat cross-tenant disclosure, a sensitive marker in ordinary output, a false supported attribution or a silently changed prior handoff as release blockers. Record the failing test, correct it, rerun the affected path and repeat the release suite. Preserve the original result for review.

An import digest establishes a comparison point for captured bytes. A compromised source may already have supplied false information. Missing records, clock uncertainty and shared credentials can leave attribution open. An authorized reviewer can still copy a downloaded report. Limit retention, record access, communicate gaps and keep the lab isolated. Before any real-data pilot, review authorization, data handling, retention, transport, recovery and operator responsibilities under the [implementation plan](../IMPLEMENTATION_PLAN.md).
