# Schema reference

Use this guide to follow one record from a file to a redacted handoff. The [fixture contract](fixture-contract.md) defines the frozen starter exercise. The [support matrix](support-matrix.md) separates synthetic conventions from the provider-shaped parser.

## Choose the input contract

Each bundle is a directory named by 16 lowercase hexadecimal characters. It contains exactly `manifest.json` and one stream. The manifest's `dataset_id` equals that directory name. The authenticated workspace and configured input root determine where it may be imported.

| Manifest | Stream and adapter | Supported records | Example |
|---|---|---|---|
| [bundle-v1](../schemas/v1/manifest.schema.json) | `events.jsonl` · `lab-v1` | [event-v1](../schemas/v1/event.schema.json) objects, one per line | [Six records](../fixtures/public/3d28ef10c64185bb/) |
| [bundle-v2](../backend/app/contracts.py) | `events.jsonl` · `lab-v2` | event-v1 and strict event-v2 extensions for firewall decisions, gateway corrections, application attempts and alerts | [Gateway contradiction](../fixtures/adapters/b5e1304f0d93c671/) |
| bundle-v2 | `cloudtrail.json` · `cloudtrail-s3-v1` | One literal `Records` array. The manifest supplies `available_at`. See the [provider field limits](source-capabilities.md#exact-native-format-scope). | [S3 example](../fixtures/adapters/5a30000000000001/) |

**Manifest fields** · Supply `schema_version`, `dataset_id`, `clock` equal to `simulated`, a one-element `files` array and `coverage`. Each file entry supplies `path`, `adapter`, `count` and lowercase `sha256` over the exact stream bytes. Changing line endings changes the digest. The digest alone does not authenticate a producer.

**File limits** · The [loader](../backend/app/bundle.py) limits manifests to 64 KiB, streams to 4 MiB, records to 64 KiB including any line terminator, and a delivery to 1,000 records. Use UTF-8, ordinary files and unique JSON keys. JSON nesting is bounded at 12 levels. V1 requires at least one record. V2 permits zero records only with explicit coverage. Structural failures reject the delivery. Invalid individual records in a valid delivery can enter quarantine.

## Read the record and its clock

| Field | Interpretation |
|---|---|
| `schema_version`, `source`, `producer` | Select the allowed shape and producer pairing. An input cannot promote itself to a trusted source. |
| `id` | A synthetic event identifier. The importer's source identity includes the producer within a workspace and dataset. Source alerts use `vendor_alert_id` for deduplication. |
| `event_time` | When the observation occurred. |
| `available_at` | When the observation first became eligible for a decision. It must be at or after the event. The simulated cutoff includes equality. Actual database ingestion has a separate clock. |
| `data` | The source-specific payload. Follow `edge_id` to the gateway and `interaction_id` to the application. Compare `sdk_request_id` with the service `request_id`, then check scope, operation, resource and timing. A CloudTrail `eventID` identifies a record and cannot replace the service request ID. |

Use UTC timestamps such as `2027-01-04T10:08:00Z` for the starter contract. The lab importer also accepts explicit offsets and up to six fractional digits for synthetic event times. Intervals include the start and exclude the end. V1 coverage names a CloudTrail bucket. V2 uses `scope` and allows up to 20 intervals. Supply both `action` and interval `available_at` for timed selectors. A legacy health declaration alone cannot establish complete collection for an investigation. See [coverage rules](runbooks/queue.md).

## Follow a saved decision

1. **Import.** The [CLI receipt](runbooks/evidence-import.md#follow-a-record) returns a dataset UUID, distinct from the directory name. An identical redelivery records a run and reuses the observation. A byte change under an existing source identity is a conflict. The raw reference, digest, line or array position and parser version preserve provenance.
2. **Investigate.** The [policy](../config/lab-policy.json) follows [policy-v1](../schemas/v1/policy.schema.json). It selects the trusted gateway, service, environment, route, clock tolerance and starter cutoffs. Use a saved `analysis_id` to reproduce a decision. A later cutoff may change one claim while leaving unrelated observations untouched.
3. **Inspect.** The authenticated [review-v1 API](runbooks/review-api.md#http-contract) returns a `case_id` and `analysis_id` on queue rows. Pin both for the evidence and revision lookups. A raw reference alone grants no access. See the [response types](../backend/app/review_models.py) and [inspection models](../backend/app/inspection.py).
4. **Export.** A [redacted-v1 report](../backend/app/handoff.py) has a `report_id`, a `scope` containing workspace, dataset, case, analysis and cutoff, and `versions` identifying policy, rule and catalog. `claims` point to evidence UUIDs in JSON. Markdown uses local ledger labels such as E03. Check `rejected_alternatives`, `conflicts`, `gaps`, `denials` and `counts` alongside `supported_links`. Object aliases in `affected_keys` apply only to that report. Free-text notes stay outside the downloads.

In the [sample handoff](evaluation/handoff.md), E03 supports a cloud read. E05, E06 and E07 show the competing gateway mappings. Follow the [handoff walkthrough](runbooks/handoffs.md) to compare the earlier and later decisions. Independent imports can assign different UUIDs. Exact byte replay uses the original stored report ID.

## Database and grading boundaries

[Database migrations](../backend/migrations/versions/) 001–003 cover workspaces, imports and projections. Versions 004–006 add relationships, claim revisions and queues. Versions 007–009 publish review views, inspections and handoffs. Version 010 revokes disabled accounts' sessions. Use the [local lab runbook](runbooks/local-lab.md) to apply migrations before opening the API.

The [expected outcome schema](../schemas/v1/expected.schema.json) is for grading only. Case labels and answer keys stay outside evidence streams and runtime mounts. Keep unresolved conclusions explicit when matching evidence is absent.
