# Browser investigations and the review API

## Open a saved case

Start Docker Desktop with Linux containers. From the repository root run the following commands. On Ubuntu use `python3`. Keep the existing volume when upgrading.

~~~sh
python scripts/setup_lab.py
docker compose up --build -d web
docker compose --profile tools build importer
python scripts/demo_reviews.py
~~~

The final command prompts privately for the local north password. It adds four synthetic deliveries to NovaBank Lab and runs their investigations through 10:09 UTC. It can be repeated. Another import records a delivery and reuses unchanged cases. Skip the command to inspect an existing workspace without adding samples.

Open [the local lab](http://127.0.0.1:8080/) and sign in as `north`. Select **Web request** to review the conflicting mapping, then **Cloud alert** to see an investigation that started without a web request. Select **Sources** to check coverage and lag. The **Datasets** tab still shows the original workspace catalog. Sign out before trying the catalog-only `south` reader.

Queue update dates use the real database clock. The first signal, decision cutoff, timeline and source availability use the synthetic clock. Each row opens the decision pinned to that material update. The latest observation for a dataset can arrive later without changing the queue. Expand **Saved claims and links** to inspect the changes. Use **Refresh** to load current results. Search and priority filters apply to loaded pages.

## HTTP contract

All four routes require a current same-origin session, an active account and one current analyst or admin membership. The server resolves the workspace from the account. The optional `X-Workspace` header is a consistency check. Supplying another ID cannot select that workspace. The React client sends this header on every review request. Requests do not run rules, create cases, write notes or publish experiments.

The [response models](../../backend/app/review_models.py) specify field types, allowed priorities, signal and reason values, and nullable fields. Responses use `schema_version` equal to `review-v1`. Arrays can be empty. An unavailable timestamp, lag, checkpoint, mapping, outcome or candidate is explicitly null. Pages contain `items` and `next_cursor`, which is null on the final page.

| GET path | Query | Result |
| --- | --- | --- |
| `/api/v1/sources` | limit, cursor | Latest delivery per dataset with parser version, checkpoint, rejections, conflicts, previous successful checkpoint and time. Source rows list accepted counts, last accepted time, simulated availability and lag in seconds, and resource and action declarations. |
| `/api/v1/cases` | limit, cursor | Latest material update per workspace case, ordered by update time and case UUID descending. Includes case, dataset and analysis IDs, service, first signal and time, rule, versions, reason, priority, disposition, changed claim names and sequence. |
| `/api/v1/cases/{case_id}` | as_of, analysis_id | Most recent published decision for the case's dataset at or before the cutoff, or the specified published analysis within that bound. Returns the saved assessment, typed reason, evidence references, parser versions, claims, counts, links, conflicts, coverage, next check, interval and limits. |
| `/api/v1/cases/{case_id}/timeline` | as_of, analysis_id, limit, cursor, order, source, start, end | Observations from one decision. Each includes the source, source ID, stable raw reference, event and availability times, outcome and warnings. The page includes the analysis ID, cutoff, selected order and time bounds. |

Use an offset or Z suffix with ISO timestamps and URL-encode plus signs. The server resolves the latest eligible published cutoff when no cutoff is given. A decision before case creation is unavailable. For a byte-stable identity across requests, send the queue row's `analysis_id` to both the decision and timeline endpoints. Compare the result with `importer --user north replay DATASET_UUID ANALYSIS_UUID`. Historical coverage comes from the saved report. Current delivery health remains separate.

- **Pagination** accepts 1–100 items, default 25. Follow the returned cursor with unchanged filters. It is signed, scoped to the user, workspace and route, expires in 15 minutes and resets on API restart. Queue pages use a fixed update watermark. Timeline pages pin the decision and break timestamp ties by source reference.
- **Timeline** accepts `order=event` (default) or `order=arrival`. Both boundaries are inclusive. The end defaults to the saved cutoff. The start defaults to 31 days before the end. The maximum span is 31 days. An optional single `source` uses a name from the source model.
- **Errors** use a generic detail string. A missing session returns 401, insufficient membership 403, inaccessible or absent case 404, invalid query 422, request limit 429 and unavailable database 503. Unknown and repeated query keys are rejected. The local process allows 120 review requests per account per sliding minute. The proxy also limits requests per client address.
- **Storage** uses migration 007. Read-only views expose the review fields without granting the API raw table access. Existing migration 006 decisions referenced by queue updates are backfilled. Running the ordinary CLI case command publishes remaining eligible snapshots. A rules-only rerun stays out of the published list. API users cannot retrieve original bytes, private notes or handoffs from these routes.

## Verification

[Database integration tests](../../backend/tests/test_review_api.py) check both signal types, historical bounds, role changes, foreign objects, delayed and empty inputs, schema fields and cursor continuity. [The host check](../../scripts/check_review.py) compares saved CLI results with real authenticated HTTP responses. [The browser test](../../frontend/smoke.mjs) switches rows while a request is held open and switches accounts at desktop and mobile widths. These checks exercise synthetic data only.
