# NovaBank Lab · Did the portal read a statement?

**Assignment** · Brief the incident lead using only fictional records available at each UTC checkpoint.

## Service and policy

The portal's `/summary` route shows totals. It should never read statements. Other tasks share the cloud role. A firewall flags a request to this route. A package finding is under review.

**Does this request explain a specific statement read?**

| Plausible explanation | Evidence that distinguishes it |
|---|---|
| The summary request triggered a read. | A trusted gateway maps the request to an interaction. Its SDK attempt matches the cloud request ID, resource, operation, workload and time. |
| Another task read the statement. | A separate workload's trace accounts for the read. A missing mapping alone leaves the relationship open. |

## Work the case

1. **10:03:01 — Edge.** Which rule matched? What did the firewall ultimately do?
2. **10:07:00 — Cloud.** Record operation, outcome, event and arrival times. Decide whether a link is justified before opening the trace.
3. **10:08:00 — Trace.** Check the mapping source, interaction and SDK attempt. Which record changed your decision?

## Submit a short handoff

For each cutoff, cite observed facts by ID, supported relationships, gaps and the next record needed. Recommend escalation, independent cloud review or further evidence collection. Preserve earlier handoffs.

A read could serve an internal operation. Assess client delivery using response or egress records tied to the data and destination. Claims of exploitation, theft or personal attribution require independent evidence.
