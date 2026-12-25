# Decision 001 — Start with a web request and one cloud operation

**Status** · Accepted for the graduation preview, weeks 1–16<br>
**Setting** · NovaBank Lab, a fictional financial institution<br>
**Decision owner** · Project maintainer

## Question

A firewall flagged a request to the customer portal. Seconds later, a cloud role read a statement. What evidence connects those events, what would disprove the connection, and what remains unknown?

## Decision

Build a local investigation that answers this question at specific evidence cutoffs, cites its sources and revises its conclusion when records arrive late. The route policy is explicit. The portal's `/summary` route should never read statement objects. A linked successful read warrants human review. The policy concerns the route's intended behavior. It cannot decide whether a human acted maliciously.

Start with this path because a trusted application trace lets a reviewer test a precise claim. The smaller exercise also works offline with synthetic data. The harder problem of linking a cloud session to an employee remains a separate investigation with a different evidence requirement.

## How to distinguish the first two cases

The [offline investigation](../../README.md#try-the-investigation) uses a synthetic clock in UTC.

| Available by | W1 and W2 | Decision |
|---|---|---|
| 10:03:01 | A package advisory and a firewall rule match are visible. The rule counted the request and the final decision allowed it. | Request the gateway mapping and application operation. Application handling remains open. |
| 10:07:00 | The cloud record shows a successful read at 10:03:02. Both cases have the same role, resource and timing. | Keep the read visible. Neither case has a trusted request-to-object link yet. |
| 10:08:00 | The gateway and application records arrive. The SDK request ID matches the S3 service request ID in W1 and differs in W2. | Escalate the linked unexpected read in W1. In W2 the application handled the request, but a link to this read remains unsupported. Review the cloud operation separately. |

W2 cannot establish that all possible connections are impossible. Additional SDK attempts could exist outside the supplied records. In either case, questions about exploitation, the operator, delivery of statement bytes to the client and data theft remain unresolved. Request a corresponding authorization decision and corroborated response or egress evidence.

## Input boundary

| Evidence family | Supported use in the planned preview |
|---|---|
| Web firewall | Distinguish rule matches from the final allow or block disposition. |
| Trusted gateway and application SDK trace | Map an incoming request to an internal interaction and to a specific downstream attempt. |
| CloudTrail S3 data events | Verify the service request ID, account, region, workload, action, resource, time and outcome. |
| Deployment history and package finding | Check whether a finding applies to the build serving the request at that time. |
| Runtime and cloud alerts | Let an independent alert initiate an investigation even if no network signal exists. |
| Coverage, approval and policy context | Identify collection gaps and expected behavior for the applicable interval. |

Use local synthetic bundles first. Validate real-format parsers separately before claiming native support. A lab operator configures which source can supply a trusted mapping. An imported record cannot grant itself that authority.

## Test environment and commitments

- Run the offline exercise and its Node regression tests. Use synthetic inputs, UTC cutoffs and separate expected results. Cloud access and tenant credentials are unnecessary.
- For the graduation build, test the same decisions through the Python engine, PostgreSQL storage, authenticated API, TypeScript case view and redacted handoffs in a local Compose stack. Use two synthetic organizations with colliding identifiers to exercise scope boundaries.
- Gate the graduation release on all ten [web scenarios](../../benchmarks/web/expected/), evidence citations, stable prior cutoffs, duplicate-safe replay, isolation, safe export and a clean installation. A reviewer must be able to reproduce the decision and identify what would change it.
- Keep live monitoring, full Entra federation, Zeek and Sysmon collectors, generalized permission evaluation, active scanning, exploit discovery, AI decision-making, external notifications, automated containment and production operation outside this preview.

## Review triggers

Revisit the decision if reviewers cannot obtain a reliable gateway mapping, the SDK request identifier is unavailable, or data preparation takes longer than the investigation saves. In each case retain the independent cloud finding, show the missing evidence and re-evaluate adapter scope before broadening the product.

See the [implementation plan](../../IMPLEMENTATION_PLAN.md), [analyst brief](../analyst-brief.md) and [threat model](../threat-model.md).
