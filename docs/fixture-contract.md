# NovaBank Lab fixtures · v1

**Purpose.** This contract freezes the inputs and grading rules for a controlled experiment. An application consuming the evidence needs only the input folder and operator configuration. Keep benchmark keys, case names, generator internals and any private reviewer inputs away from the application. The public exercises are inspectable training examples. The private evaluation remains separate.

## Files and validation

| Path | Role |
|---|---|
| [Manifest schema](../schemas/v1/manifest.schema.json) | One opaque dataset, one local stream, count, SHA-256 digest and bucket coverage intervals |
| [Event schema](../schemas/v1/event.schema.json) | Strict envelope and one of six producer-specific data shapes |
| [Operator policy](../config/lab-policy.json) and [schema](../schemas/v1/policy.schema.json) | The synthetic organization, trusted gateway, route, clock tolerance and three checkpoints |
| [Answer schema](../schemas/v1/expected.schema.json) | Grading vocabulary and distinct forms for materialized and planned cases |
| [Validation code](../benchmarks/web/validate.py) | Format, chronology, coverage, relationship integrity, leakage checks and visible evidence at each cutoff |
| [Case keys](../benchmarks/web/expected/) | Four starter cases with evidence IDs by cutoff and six extended cases with setup and decision criteria |

**Serialization.** Use UTF-8. The generator sorts object keys and writes LF-terminated JSON Lines. Digests cover the exact event file bytes. Use only manifest.json and events.jsonl inside an opaque 16-lowercase-hex directory. The digest detects changed bytes relative to the manifest. It cannot authenticate the source. Never reuse the dataset ID as a predictor.

**Scope.** Record IDs must be unique per dataset. The same synthetic identifiers recur across isolated exercises intentionally. In a stored system use the authenticated organization, dataset and producer scope in addition to the observed ID. Reject answer fields, reserved case labels, declared trust, extraneous files and duplicate JSON keys. The generator's exact byte check additionally detects changes beyond those caught by vocabulary checks. A schema cannot guarantee that arbitrary strings contain no covert labels.

**Time.** The exchange format is deliberately narrow. Use real UTC calendar timestamps such as `2027-01-04T10:03:02Z` with second precision. Omit no required fields. Only a deployment's `valid_to` accepts null, meaning open ended. Intervals include the start and exclude the end. At a cutoff an event is visible when `available_at <= cutoff`, even when it happened earlier. Simulated arrival does not measure provider latency. A normalized import in later work must retain original time and precision separately.

**Matching.** A role and nearby timestamps cannot identify a request. The lab maps an allowed edge request to a trusted gateway for the same service and environment, then to a deployed build and application interaction. Match the SDK attempt's service request ID to the S3 request ID in compatible account, region, workload, action, bucket and key context. The object identity here is the exact pair (bucket, key). It says nothing about full transfer, object version or delivery to the client. Independent operations and denied outcomes stay visible.

**Policy.** The portal's summary route should never perform GetObject on the statements bucket. The operator file approves gateway-lab for these offline fixtures. It does not authenticate a producer in the real world. The configuration permits 0–60 seconds of skew and starts at 3 seconds. For the later engine this bounds the absolute SDK-to-service event-time difference after a stable identifier match. It never extends a cutoff or creates a link alone. The contract validator checks relationships in the complete starter bundles and deliberately accepts an unmatched SDK operation. It does not run a detection engine.

## Expected outcomes

Each materialized key contains exactly three checkpoints. Each checkpoint lists required and forbidden claims, all available evidence IDs, a reason and the next record to request. The case-level evidence list is the pool for grading. Later claim-level citations must identify the specific supporting subset. Treat ungraded claims as outside the stated test. Do not assume missing evidence proves a negative.

| Reason code | Meaning |
|---|---|
| awaiting_operation | Counted match permitted by the web firewall, no operation visible yet |
| awaiting_trace | Cloud activity visible, no trusted path yet |
| matched_success | Trace establishes a successful unexpected operation |
| request_id_mismatch | Application handled the request, captured operation differs |
| blocked_at_edge | Block applies to this web request, other activity remains independent |
| matched_denial | Attempt matched, access denied |
| behavioral_alert | Independent source alert, cause unknown |
| conflicting_mapping | Equally authoritative mappings disagree. Preserve the prior handoff and withdraw its affected conclusion. |
| cloud_first | Cloud investigation can start during a network coverage gap |
| approved_export | Preserve approval scope, deduplication and tenant separation |
| retired_build | Historical finding is distinct from the current deployment |
| unverified_coverage | Missing selector or delivery evidence prevents a reliable activity total |

W01–W04 are the four frozen starter bundles. The v1 validator still reports six planned scenarios. W05–W10 now run as [extended bundles](../fixtures/adapters/) using their original criteria. The [host scorer](../scripts/score.py) maps the opaque inputs to those criteria outside the engine. See the [queue guide](runbooks/queue.md) for cutoff times, scoped coverage, duplicate handling and the two-workspace exercise.

## Vendor field checks before live use

| Source | Compare an authorized export against these assumptions | If the evidence is absent |
|---|---|---|
| Web firewall | Verify host service, request ID provenance, final action, rule count, request scope, client address provenance, event time and redaction. Check [AWS WAF field definitions](https://docs.aws.amazon.com/waf/latest/developerguide/logging-fields.html). | Keep the edge decision without attaching a service operation. |
| Gateway | Check whether a trusted internal producer maps the same edge ID to an internal interaction, whether callers influence it and whether the mapping survives sampling. Review [trace context boundaries](https://opentelemetry.io/docs/concepts/context-propagation/). | Leave the web-to-application path unresolved. |
| SDK span | Verify actual per-attempt response metadata, retries, role and region context, action, raw key encoding, timing precision and linkage to the interaction. Compare [S3 request identifiers](https://docs.aws.amazon.com/AmazonS3/latest/developerguide/get-request-ids.html). | Preserve observed operations independently. |
| CloudTrail | Check coverage selectors and gaps, service request ID versus event ID, account scope, principal and session, event name, resource, error and result semantics. Compare [record fields](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html). | Report unknown outcome or incomplete scope. Do not guess success. |
| Deployment | Verify environment, immutable digest, overlapping rollout intervals, clock source and exact build handling the request. | Avoid selecting a build from the service name alone. |
| Advisory | Confirm the relevant artifact digest, component, version, vendor assessment, patch status and advisory time against the source format. | Preserve exposure as under review without asserting exploitation. |

**Week 5 field review.** The [capability report](source-capabilities.md) describes the extended contracts, synthetic CloudTrail envelope and remaining evidence gaps. Gateway-to-interaction mapping and per-attempt SDK request IDs still require an authorized paired capture. The extended examples are separate from the frozen v1 benchmark.
