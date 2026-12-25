# Source support matrix

Every shipped example uses fictional data. The importer reads local files. No source polls an API, captures packets, accepts webhooks or requires a provider account. A **native format tested** label describes a parser exercised on a provider-shaped fixture. **Authorized lab verified** would require a documented comparison with an approved export from an isolated system. No source currently has that status.

| Source | Status | Evidence accepted today | Missing before a live connector |
|---|---|---|---|
| Web firewall | **Synthetic only** | `edge-lab` distinguishes rule actions from the final decision. Unknown final actions stay unresolved. | Verify host-specific request IDs, filtering and redaction. Budget for request logging, delivery and storage. |
| Gateway | **Synthetic only** | `gateway-lab` maps an edge ID to an application interaction and build. Contradictions remain visible. | Establish trusted server-side IDs and mapping provenance. Review gateway or trace export rights and retention costs. |
| Application SDK | **Synthetic only** | `app-lab` records a GetObject attempt and the returned service ID when available. | Capture metadata per retry, verify sampling and compare service IDs with a paired record. Allow for telemetry volume and any licensed exporter. |
| Deployment | **Synthetic only** | `deploy-lab` supplies an artifact digest and validity interval. | Verify build identity and rollout overlap. Review access to deployment history, registry retention and export permissions. |
| Package inventory | **Synthetic only** | `catalog-lab` links a fictional advisory to a digest. The affected version and exploitation remain unresolved. | Require package versions, applicability evidence and advisory feed terms. Check feed subscription and redistribution limits. |
| Runtime and cloud alerts | **Synthetic only** | `runtime-lab` and `cloud-alert-lab` provide producer-scoped alert IDs, severity and context. | Verify field semantics and deduplication. Check vendor access, API quotas, license and historical export costs. |
| Collection coverage | **Synthetic only** | A manifest can declare scoped time intervals. A gap limits the conclusion. | Verify selector configuration, delivery completeness and permissions to inspect audit settings. Account for data-event logging and storage. |
| S3 lab interchange | **Synthetic only** | `cloud-lab` explicitly labels synthetic GetObject outcomes. | This is a fixture convention. A live exporter needs independent outcome evidence. |
| S3 CloudTrail file | **Native format tested** | One uncompressed [synthetic 1.11 envelope](../fixtures/adapters/5a30000000000001/cloudtrail.json) with GetObject data events and a GetBucketLocation management event. | Verify real record shape, delivery, account scope, selectors and error semantics. Check permission to retain records and charges for data events, transfer and storage. |
| CloudTrail management and STS | **Native format tested** | [SAML issuance](../fixtures/identity/session.json) and management context in an uncompressed file. The identity exercise correlates temporary identifiers with [S3 data events](../fixtures/identity/access.json). | Verify issuer, provider, direct federation path, actual field presence, delivery scope and retention costs. |
| Entra sign-ins and directory audits | **Native format tested** | Two [sign-ins](../fixtures/identity/signin.json) and a [directory change](../fixtures/identity/audit.json) in separate Graph v1.0 value arrays. | Check tenant licensing, audit permissions, consent, retention, pagination and export limits. No Graph client is included. |
| Historical account bindings, issuer adjudication and policy snapshots | **Synthetic only** | [Cloud identity replay](runbooks/cloud-identity.md) uses separate trusted inputs with effective dates. It reports a partial policy view. | Verify who can author historical bindings and retain approvals, policy revisions and coverage. Budget for archival access. |
| Live traffic, identity-provider streams, general endpoint logs, active scanning, notifications and response actions | **Unsupported** | No live connector or automatic action. An alert in a synthetic file remains an observation. | Define a separate scope, authorization, provider terms, operating budget and test plan before adding any integration. |

## Interpreting a result

A synthetic read labeled successful can support an operation claim. The native-format S3 parser leaves success unknown when there is no decisive error evidence. A management event cannot fill a gap in object data events. Neither a read nor a package finding proves a user received bytes or exploited a vulnerability.

The [field comparison](source-capabilities.md) lists the accepted provider fields, omissions and version boundaries. The [schema reference](schema-reference.md) explains how records become claims. To check the examples, follow the [source health exercise](runbooks/evidence-import.md#check-source-health).

The final column lists questions for future integration work. No paid service or vendor dataset is bundled. Before changing a support rating, document the tested producer and version, approved environment, data rights, fields checked, unsupported cases and date. Publish a synthetic equivalent and a field comparison only. Keep source exports and credentials outside the repository.
