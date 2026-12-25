# Source support and field coverage

Week 5 validates observations before correlation. A parser reports what arrived, when it became available, where the bytes live and which fields are missing. It makes no decision about causation, exploitation or incident severity.

## What has been tested

**Simulated** means a project-defined interchange contract passed local tests. **Native-format tested** means a hand-authored synthetic record follows a documented provider layout. **Independently verified** requires comparison against an approved disposable-system export. No such export was supplied. No adapter has this last status.

| Family | Support | Contract and example | Missing fields or limits |
|---|---|---|---|
| Web firewall | Simulated | `edge-lab` supplies service, environment, route and individual actions. The [extended example](../fixtures/adapters/5a30000000000002/events.jsonl) has two COUNT actions and a final BLOCK. | V2 accepts an absent address, edge ID or final disposition with warnings. Never infer the final action from a rule. |
| Gateway | Simulated | `gateway-lab` maps an edge ID to an interaction, service, environment and build. See the [starter stream](../fixtures/public/3d28ef10c64185bb/events.jsonl). | Missing IDs, arbitrary producers, external trace fields and extra trust flags fail validation. A fixed synthetic producer name provides no real-world authentication. |
| SDK operation | Simulated | `app-lab` supplies interaction, service, environment, build, account, role, region, operation and bucket/key. V2 adds route and a positive attempt number. | V1 lacks route and attempt number. V2 can omit the returned request ID. Warnings keep those gaps visible. No native SDK exporter has been checked. |
| Deployment | Simulated | `deploy-lab` supplies service, environment, build, artifact digest and a validity interval. Start is inclusive. Null end is open. | Missing identity or invalid interval fails validation. Build overlap and attribution belong to the investigation layer. |
| Package advisory | Simulated | `catalog-lab` supplies artifact digest, component, advisory ID, observation time and `under_review` status. | The component version is missing and produces a warning. Exposure and exploitation remain unresolved. |
| Independent alert | Simulated | `runtime-lab` or `cloud-alert-lab` supplies a vendor alert ID, severity, service, resource and time. Severity is retained verbatim. | The vendor ID is the producer-scoped identity. Missing fields fail validation. There is no implied web request, CVE or actor. |
| Collection coverage | Simulated | Manifest intervals declare a source, scope, start, end and status. The originating run retains the manifest and its digest. | Declarations cannot verify a sensor or selector. Missing settings stay unknown. |
| S3 interchange | Simulated | `cloud-lab` supplies an explicit synthetic outcome and request ID in W1–W4. | The explicit result is a fixture fact. Never apply that convention to an AWS log. |
| S3 CloudTrail | Native-format tested | [Synthetic Records envelope](../fixtures/adapters/5a30000000000001/cloudtrail.json) with three GetObject events and one GetBucketLocation event. | One uncompressed file. No API access, organization trail reconciliation, live selectors or independently verified export. |

## Contract versions and boundaries

- The original [manifest](../schemas/v1/manifest.schema.json) and [event](../schemas/v1/event.schema.json) shapes remain unchanged. The lab-v1.1 parser projects all six families, including a one-element list for the original WAF rule action. Original text, offset and fractional precision remain available. V1 still uses the starter decision pairs.
- [Bundle v2](../backend/app/contracts.py) accepts one approved file. The lab-v2.2 parser handles v1 records and strict event-v2 extensions for WAF, application, gateway corrections and source alerts. The s3-v1.0 parser handles the CloudTrail envelope. The manifest declares the format. Each record must identify itself consistently. There is no fallback to a more permissive parser.
- The operator selects a synthetic integration inside an authenticated organization. Dataset scope further separates each bundle. Storage deduplicates exact bytes under the producer and observed ID. A byte change under the same identity is a conflict. Native event and SDK service request identifiers serve different purposes.
- Each projection has a scoped original-record reference, parser version, normalization version and warning codes. Replaying accepted data with a new parser can add a projection. Previously stored bytes and projections stay intact. The CLI exposes metadata by default. Inspecting original bytes requires an explicit option and analyst or administrator membership.
- The provider-shaped input has the same file, depth and per-record limits as the [local importer](runbooks/evidence-import.md). Reject unsupported files, archives, mismatched dimensions, duplicate JSON keys or a corrupt envelope before ingesting its contents. Quarantine individual unsupported records in a structurally valid envelope. No event can set a membership, adapter configuration or trust decision.

## Provider field comparison

| Technical reference | Implication for this lab |
|---|---|
| [AWS WAF log fields](https://docs.aws.amazon.com/waf/latest/developerguide/logging-fields.html) | The service generates the request identifier. Its meaning depends on the host, including the ALB trace-ID case. Keep the final action distinct from matching nonterminating rules. The lab does not parse actual WAF log exports or infer a gateway mapping. |
| [OpenTelemetry context propagation](https://opentelemetry.io/docs/concepts/context-propagation/) | Caller-provided context may be forged. The lab requires its controlled gateway producer. There is no assumption that standard trace propagation supplies this mapping. |
| [Amazon S3 request IDs](https://docs.aws.amazon.com/AmazonS3/latest/developerguide/get-request-ids.html) | The modeled SDK value corresponds to the service request identifier from response metadata. The extended host identifier is separate. Availability per retry and equality with a recorded CloudTrail request ID still need a paired capture. |
| [CloudTrail log examples](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-examples.html) and [record fields](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html) | Process each member of Records separately. Keep eventID, requestID, eventTime, eventCategory and error evidence distinct. A read can have null response elements. An empty error field cannot establish the result by itself here. |
| [CloudTrail user identity](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html) | The principal account, recipient account, session ARN and issuer role ARN may differ. Preserve each supplied value separately. No assumption identifies the human behind a temporary session. |
| [S3 CloudTrail events](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html) and [data-event collection](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html) | GetObject is an object data event. Management history alone cannot demonstrate object-read coverage. Require separately supplied selector and delivery evidence for any operational claim about absence. |

## Exact native-format scope

The adapter requires a literal top-level `Records` array, `s3.amazonaws.com`, `AwsApiCall`, a GUID-shaped `eventID`, UTC `eventTime`, and the explicit category and operation pair. The implementation accepts version strings 1.07 through 1.11. The included example exercises 1.11 only. Older and newer formats remain unverified. When present, the management and read-only flags must agree with the accepted operation. Additional provider fields are retained only in the original bytes.

| Input | Projection and limitations |
|---|---|
| Data / GetObject | Cloud observation scoped to a bucket and key if both exist. Keep case, slashes, plus signs and percent escapes verbatim. No URL decoding, object version matching, access point parsing or fallback from resource ARNs. |
| Management / GetBucketLocation | Distinct `s3_management` observation with a warning. Excluded from object data counts. The adapter rejects other service, action and category combinations. |
| eventID and requestID | The GUID is normalized to lowercase as source identity. The optional service request ID remains case-sensitive. Missing request IDs yield a warning and no substitute join key. |
| recipientAccountId, awsRegion and userIdentity | Preserve recipient account, region, principal ID, identity type, principal account, session ARN and role issuer ARN when present. Missing principal, region or recipient account generates a warning. |
| requestParameters | Read bucketName and key separately. Missing fields generate warnings. Never construct an object identity from a partial pair. |
| Error evidence | An explicit AccessDenied or AccessDeniedException code yields denied. A single other code yields failed. Conflicting codes or no code yield unknown. Inspect top-level and nested response error codes. Error text, readOnly, absent errors, null responses and transferred-byte counts cannot establish successful delivery. No native success inference is enabled. |
| Arrival and source location | The operator supplies simulated `available_at` in the manifest. Each raw record retains its exact JSON value bytes and 1-based array position. The file digest covers the whole envelope. Keep the input file separately if the original wrapper formatting is required. |

## Verification and next evidence

The [unit probes](../backend/tests/test_adapters.py) and [database tests](../backend/tests/test_import.py) check fields, byte references, cross-organization denial, conflicts, replay and coverage. Run them with `docker compose --profile test run --build --rm test`. For a CLI walkthrough, see [source health](runbooks/evidence-import.md#check-source-health).

Before upgrading a support claim, compare a permitted capture privately against the above field list. Check the host-generated edge identifier, gateway provenance, retry-specific SDK response metadata, service ID equality, account boundaries, key representation, delivery gaps and explicit result evidence. Publish only a synthetic equivalent and a field summary. The first integration risks remain the edge-to-gateway mapping and SDK attempt identifiers.
