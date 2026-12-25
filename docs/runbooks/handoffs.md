# Cited notes and redacted handoffs

## Review the synthetic gateway correction

1. [Load the lab examples](review-api.md#open-a-saved-case). Sign in as `north`. Search for `b5e1304f`, then open **Web request**.
2. Choose 10:08 UTC on 4 January 2027. Follow **Notes and exports** and select **Open notes and report history**. Choose an assessment, type a short synthetic note, cite the gateway and application records and save. Open a citation to check the matching fields. The note shows its authenticated author and save time. The simulated evidence clock is separate.
3. Choose **Export JSON** or **Export Markdown**. The first request freezes both representations. Check the report ID in each file. To retrieve the exact pair later, use **Report history**. Saving another note or revision creates a different report on the next export.
4. Use **Edit note** to append a correction. Only the author may revise a current note. The older text remains visible as superseded. A stale edit returns 409. Reload notes and compare versions. Unsaved drafts are local to the selected case and cutoff.
5. **Reset to latest** and compare claim revisions. The second gateway record at 10:09 breaks web attribution. The successful read remains. Open report history at this cutoff to find earlier reports marked **Superseded**. Download the prior report again and compare its bytes. Export the current decision and compare its claims, conflicts, counts and next check with the [redacted example](../evaluation/handoff.md).

## Check an assertion

In Markdown, each E-number points to the evidence ledger in the same file. JSON uses evidence UUIDs directly. Each ledger entry identifies one observed source, occurrence and receipt times, parser and normalization versions, import run, line and record and manifest digests. With permission in the original lab, match the UUID against **Provenance** in the evidence drawer. The scoped API lookup is documented in the [review contract](review-api.md#http-contract). Import and evidence IDs belong to one deployment. A fresh import can have different IDs.

Review **Computed claims and citations** alongside **Supported links** and **Rejected or unresolved links**. Each link lists matching attributes, confidence, reasons and supporting observations. Denials are separate from successful activity. An object alias groups a distinct bucket and key seen in successful reads inside this decision. Aliases have no meaning across reports. Missing coverage or an empty denial list cannot rule out activity. A cloud read alone does not establish delivery to a client.

## Keep separate operations in the handoff

The suggested next record addresses the primary route decision. Check each observed operation before closing a case. If a cloud success has no matching SDK request, review that read independently. If an application attempt still lacks a result, request its service audit record. A later denial for one request leaves any separate success open for attribution. Add a cited assessment for each unresolved thread and check that the receiving analyst can identify the next source to consult. The private note body stays out of the export.

### Verify the W2 checklist

Use the [review exercise](../evaluation/w2-review.md) to load both examples. In **SDK attempt**, open **Open questions** under **Next evidence**. Each reference opens the cited record. Compare the application’s `sdk_request_id` with CloudTrail’s `request_id`. Shared timing, role and object do not establish that they belong to the same operation.

| Bundle and cutoff (UTC) | What remains open |
| --- | --- |
| W2 `569fc6a8`, 10:08 | Find the SDK record for the successful read. Separately request the service audit result for the original SDK attempt. |
| Control `098ca945`, 10:08 | Both questions are open. The later denial is unavailable at this cutoff. |
| Control `098ca945`, 10:09 | The denial answers only the original attempt. Find the SDK record behind the separate successful read. |

The control opens at 10:09, when the denial updated the existing case. Choose 10:08 to see both questions and **Reset to latest** to compare. Repeating the exercise adds no duplicate update. Checking a question records your progress only while this view is open. A check mark cannot resolve a claim, change priority or update the exported recommendation. Save cited notes for the next shift.

## Disclosure boundary

- A report describes the published investigation for one authorized workspace, case, dataset and analysis. The saved decision includes the observations and competing explanations visible at that cutoff. It excludes later evidence, quarantined inputs, unpublished experiments and unobserved traffic.
- The server builds a new document from approved fields. It omits source payloads, object names, user identities, IP addresses, credentials, headers, query strings, unfiltered selector declarations and source request IDs. The policy explanation can name the synthetic route and policy bucket. Provenance uses opaque record IDs. A digest checks stored bytes, without authenticating the original producer.
- Browser notes are shared with authorized analysts and admins in the workspace for that case and decision. Only current assessment codes, citation UUIDs, note IDs and timestamps enter the report. Authors, free text, superseded drafts and the older CLI note store are excluded. The decision engine never consumes notes. Markdown uses fixed headings and bounded inline code spans with escaped markup and controls. JSON is an attachment. Treat downloads as sensitive local files and store them outside Git.
- Existing `note`, `replay` and `handoff` CLI commands are private local records. They may contain full notes and policy data. Use `export` for the redacted files. The demo uses synthetic data only.

## Reproduce a report in the CLI

Use the case and analysis UUIDs from **Scope and cutoff**. Include the report ID for exact replay. The importer prompts for the local password. Rebuild the importer after upgrading. To save redirected output, use a private location outside version control.

~~~sh
docker compose --profile tools build importer
docker compose run --rm --no-deps importer --user north export CASE_UUID ANALYSIS_UUID --format json
docker compose run --rm --no-deps importer --user north export CASE_UUID ANALYSIS_UUID --format markdown --report REPORT_UUID
~~~

The CLI and HTTP route share the same authorization requirements for published decisions, redaction function and stored bytes. Without a report ID the server uses the current assessment revisions for that decision. Requesting an archived ID from a different case or decision fails.

## HTTP and audit

All paths below start with `/api/v1/cases/{case_id}`. Every request requires a live session, one active analyst or admin workspace and an eligible published analysis. POST requires the configured same-origin header and JSON. The browser supplies the workspace ID as an additional consistency check.

| Method and path | Inputs | Outcome |
| --- | --- | --- |
| GET `/notes` | Required `analysis_id` query parameter | Workspace note revisions and report metadata. The latest decision shows the case archive. Historical views show only reports for the selected decision. |
| POST `/notes` | `analysis_id`, printable single-line `body` of 1–2000 characters, `assessment` of `follow_up`, `escalate` or `review_context`, 1–20 distinct `citations` from evidence `raw_reference` values, optional `previous` note UUID | 201 with a new immutable note ID. A different author cannot edit it. |
| POST `/exports` | `analysis_id`, `format` of `json` or `markdown`, optional `report_id` | Attachment, no-store, `X-Report-ID` and a generated filename. Each download rechecks authorization. |

Migration 009 adds append-only notes, report pairs and a review audit table. Successful note reads, additions, revisions, evidence inspection, private replay and downloads record the actor, action, target, dataset and database time. Published operations include the case and analysis. Note writes, inspections and downloads include a digest. Runtime roles cannot rewrite these rows. The earlier decision audit still records queue changes and local CLI notes and handoffs. The lab has no external audit sink, retention service or public file links.

[Database checks](../../backend/tests/test_handoff.py) exercise all ten scenarios. [CLI comparisons](../../scripts/check_review.py) and [Chrome checks](../../frontend/smoke.mjs) run on the disposable stack. With the disposable synthetic walkthrough loaded, `python scripts/check_review.py --record` refreshes the example from the W6 decision without free-text notes.
