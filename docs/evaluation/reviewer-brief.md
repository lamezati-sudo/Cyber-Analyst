# NovaBank Lab · Portal review

This voluntary exercise uses fictional evidence. You can stop or skip a question at any time. The facilitator will ask permission to record anonymous timing, evidence choices and answers for aggregate reporting. Decline if the cases are familiar. Do not include personal details, workplace information or real incident data.

## Assignment

The portal’s `/summary` route should never perform `GetObject` on the `statements` bucket. Several tasks share the portal’s cloud role. Only `gateway-lab` is approved to map an edge request to an application interaction. The policy permits up to three seconds of SDK and service clock skew. The manifest declares object coverage from 09:40 through the cutoff. Collection completeness is unverified. For both exercises, the redacted account, role and object key agree across the application and cloud observations. Those shared fields alone cannot establish which request caused an operation.

Work independently on each assigned case as of **4 January 2027, 10:08 UTC**. Treat IDs as local to the case. Do not use other tabs, external references, previous handoffs or the repository. Use the timeline search to find fields and identifiers. Clear the filter to see all records. If given an investigation screen as well, you may use its evidence drawer and decision view. Verify suggestions against the observations.

You have eight minutes per case. Use a separate blank page for each handoff. Give your best answer once, in your own words. Cite the timeline record IDs supporting each statement. Tell the facilitator when you finish.

## Handoff form

- Which rule action and final edge disposition do you see?
- What did the application do? Which evidence connects it to the request?
- What happened in cloud storage? Explain whether the web request accounts for the observed operation and what supports your conclusion.
- What impact is known? What remains uncertain?
- What should the next analyst do, and which specific record would help?
- Which evidence did you inspect? Include records that affected your confidence, even if you did not cite them above.

## Optional feedback after both cases

1. Rate confidence in each handoff from 1 (low) to 5 (high).
2. Which step took the most effort or was difficult to verify?
3. Did the interface suggest a conclusion you disagreed with? What evidence led you there?
4. What one change would make the next handoff easier to check?
