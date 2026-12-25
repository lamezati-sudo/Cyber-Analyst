# Baseline and verification log

## Starting point

The four synthetic investigations use a local policy and a reproducible evidence bundle per case. Run the [quickstart](../README.md#try-the-investigation) to compare the first two.

| Check from the Cyber workspace root | Observed |
|---|---|
| git --version | 2.56.1.windows.2 |
| node --version | 24.17.0 |
| python --version | 3.14.6 |
| python package jsonschema | 4.26.0 |
| node --test tests/reference.test.js | Checkpoint and evidence tests |

These versions describe the observed environment. Docker, a database, native cloud imports and live monitoring are unnecessary for this milestone.

## Compare the two cutoffs before revealing the trace

The [viewer](../benchmarks/web/inspect.js) filters by availability time. Review the records at each cutoff before advancing to the next one.

| UTC on the fictional clock | Visible records | Case 01 | Case 02 |
|---|---|---|---|
| 10:03:01 | Advisory, deployment, firewall | Firewall counted a match and allowed the request. Request the gateway and application activity. | Same evidence and decision. |
| 10:07:00 | Advisory, deployment, firewall, cloud | Cloud read occurred, association unresolved. Obtain the mapping and SDK attempt. | Same evidence and decision. |
| 10:08:00 | Advisory, deployment, firewall, cloud, gateway, application | Matching SDK and service request IDs support an unexpected read. Ask for authorization and response evidence. | The SDK ID differs. Review the independent cloud read and find the corresponding SDK attempt. |

An internal service can use the result without returning it to the client. Neither exercise identifies the operator or proves an exploit, delivery or theft. A second AI reader independently checked the distinction. External human feedback remains pending.

Use the commands in the README to reproduce these checks with no cloud account.

## Clean baseline verification

Verify from an empty checkout with the pinned Python dependencies and Node.js.

| Check | Observed result |
|---|---|
| Fixture reproduction | 4 bundles, 22 events, byte-for-byte matches |
| Contract validation | 12 checkpoints with 6 additional planned cases |
| Python suite | 21 passed |
| Node suite | Compare visible evidence and source relationships across cutoffs |
| Relative Markdown file links | Verify from the checkout |

Case 01 and Case 02 differ in one event field, the SDK request identifier. The dataset directories and integrity digests also differ. These tests verify synthetic records and their grading criteria. They do not measure production detection accuracy.

## Independent evaluation reservation

One automated author received only the two input schemas, fictional policy and brief. A separate Week 14 archive was prepared locally and its SHA-256 was verified without examining its assessment. It stays in an ignored private directory outside the public suite. Freeze the candidate before opening it and use the [review guide](reviewer-guide.md). This reservation is technical preparation only. It does not represent a practitioner evaluation.
