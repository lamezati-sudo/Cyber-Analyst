# Changelog

## Unreleased · Separate request follow-ups

- Added evidence links and temporary review marks for unresolved SDK outcomes and attribution of successful reads. The primary recommendation, queue rules and saved export formats are unchanged.
- Added a [fictional exercise](docs/evaluation/w2-review.md) with a delayed service result and checks for cutoff changes, duplicate updates and byte-stable handoffs.

## Unreleased · Full MVP acceptance

- Published a [32-check acceptance matrix](docs/acceptance/full-mvp.md) for one pinned synthetic candidate, including per-check limits, evidence and a reproducible NovaBank handoff.
- Added CI checks for the original requirement text, raw and normalized provenance, source health, timeline ordering, finding references, conflicting identity history and absent coverage.

## Unreleased · Multi-source investigation and case ownership

- Open [NovaBank](docs/runbooks/investigations.md) from an IP, device, account, event, alert or resource. Follow time-bounded links to their supporting records and conflicts.
- Review the timeline, source health and redacted evidence. Distinguish observed requests from configured access and unsupported attribution.
- Assign a case, cite records and resume another analyst's saved search. Migration 011 stores append-only revisions and rejects stale updates. Re-publish earlier detection exercises to index them.

## Unreleased · Five detection rules

- Compare 18 synthetic [detection scenarios](docs/runbooks/detections.md) under a saved configuration. Inspect time, read volume, process relationships, network corroboration and related signals.
- Distinguish retries, denials, unknown outcomes and partial responses. Keep approved activity visible for review.
- Save a scoped review, search the supporting records and download the redacted report from Datasets. The stack tests exercise two workspaces with colliding identifiers.

## Unreleased · Network and endpoint evidence

- Replay [P14](docs/runbooks/endpoint.md) across synthetic Zeek and Sysmon exports. Compare the local process and flow evidence with a separately established cloud account.
- Checkpoint bounded files, deduplicate rotated records and save the handoff in the authenticated lab. Display source counts without publishing command lines or file paths.
- Withhold attribution when leases, sensor coverage, direction or competing observations prevent an unambiguous match.

## Unreleased · Cloud identity and historical context

- Reconstruct an account binding across four [historical handoffs](docs/evaluation/identity-handoffs.md) using fictional CloudTrail and Entra exports. Save and reread each revision through the authenticated importer.
- Separate direct SAML issuance, directory history, role trust and bucket policy evidence. Keep the operator, endpoint, exact sign-in and effective permissions unresolved.
- Run [P01–P09](docs/runbooks/cloud-identity.md) independently of the frozen web benchmark. Live collection and a browser identity view remain outside this milestone.

## 0.1.0 · Local release candidate

The [release review](docs/releases/0.1.0.md) records the tested scope, recovery procedure and remaining decisions. The proposed tag is `v0.1.0`. No public release or license has been approved.

### Investigation workflow

- Follow one synthetic portal request from a firewall decision through a trusted gateway and application SDK attempt to an S3 observation. Inspect the active build, deployment history and collection gaps at each cutoff.
- Start from an independent runtime or cloud alert. Distinguish missing evidence, a blocked request, a denied operation, conflicting mappings and a confirmed service read.
- Inspect citations in a keyboard-accessible workspace, compare revisions and reproduce an earlier Markdown or JSON handoff. Private note text stays out of exported reports.

### Reliability and evaluation

- Imports preserve original bytes, quarantine malformed input and resume after interruption. Exact redelivery reuses decisions and queue updates.
- Schema 010 revokes disabled users’ sessions. Conflicting revisions return a conflict response. Runtime roles cannot rewrite the audit trail.
- The release check covers the offline comparison, browser controls for blocked and denied cases, a session-free database restore, and deterministic benchmarking across ten synthetic investigations and their variations.

### Compatibility

Use PostgreSQL 17 and migrations 001–010. Runtime rules remain `web-cloud-3` with `policy-v1` and `triage-1`. There are no rule, fixture, schema or product UI changes relative to the Week 15 checkout. Keep the lab on loopback with fictional evidence. Human evaluation remains pending.
