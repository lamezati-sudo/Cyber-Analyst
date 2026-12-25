# Decision 002 · Evidence required for web attribution

**Accepted for the synthetic preview.** IP addresses and timestamps help locate records. They cannot establish a causal link. A proxy can hide several clients behind the same address. Concurrent workers can share a role or retry a request. The time a record arrives can also differ substantially from the time of the event.

Require a final allow decision, an operator-approved gateway mapping, an application interaction on the active build and a matching SDK and storage service request ID. Check workload scope, operation, resource and time. Count a denial as an attempt. Preserve an independent cloud read even if web attribution fails. Keep the earlier decision available when contradictory evidence arrives.

The tradeoff is abstention when an otherwise plausible trace lacks a deployment or trusted mapping. The [fixed cases and withheld-input controls](../evaluation/results.md) measure that choice. W2 rejects a tempting time match. W6 withdraws one link after receipt of inconsistent mappings. Neither case establishes who operated the client or whether bytes reached it.
