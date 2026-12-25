# What connects a web request to an S3 operation?

Across ten fixed synthetic investigations, Cyber-Analyst recovered **3 of 3 supported attempts** and linked **0 of 7 unsupported pairs**. An exact-identifier comparison tied it. The difference surfaced when the deployment record was withheld. Exact identifiers still matched, while the investigation engine withheld attribution because it could no longer verify the active build.

[Deterministic results](results.json) · [Candidate manifest](candidate.json) · [Timings](timings.json) · [One-minute walkthrough](../walkthrough.mp4) · [Human review protocol](review.md)

## Read the numbers

The unit is one possible edge request and object operation at a particular cutoff. A pair is eligible when both observations are visible, including a blocked request. A supported link attributes an **attempt**, which can succeed or be denied. Checkpoints without both observations still count for evidence, impact, claim and replay checks. Their absence cannot improve link recovery.

| Input group | Cases / checkpoints | Supported attempts recovered by engine / exact / time | False links by engine / exact / time |
|---|---:|---|---|
| Fixed W1–W10 | 10 / 22 | 3/3 · 3/3 · 3/3 | 0/7 · 0/7 · 5/7 |
| Renamed and shuffled, seeds 19 and 47 | 20 / 44 | 6/6 · 6/6 · 6/6 | 0/14 · 0/14 · 10/14 |
| Three additional challenges | 3 / 4 | Unavailable, zero positive pairs | 0/2 · 1/2 · 2/2 |

Checkpoints in one investigation are correlated. The 20 shuffled exercises repeat the same ten underlying cases. The additional challenges modify two of those cases. This small, deliberately constructed set cannot estimate real incident rates or establish superiority over a deployed product.

| Fixed case | Checkpoints | Observation at the last cutoff |
|---|---:|---|
| W1 | 3 | A trusted late match supports one unexpected successful read and escalation. |
| W2 | 3 | The SDK and cloud IDs differ. The separate read still matters. |
| W3 | 3 | The edge blocked the request. The cloud observation survives. |
| W4 | 3 | The linked attempt was denied. No linked success. |
| W5 | 2 | A runtime alert opens a case without an exploit assertion. |
| W6 | 2 | At 10:09 conflicting gateway mappings withdraw the 10:08 attribution. The application observation and successful cloud read remain. |
| W7 | 2 | A cloud alert opens the investigation without requiring edge data. |
| W8 | 2 | One logical queue update survives duplicate delivery. Only the authorized workspace sees approval context. |
| W9 | 1 | A retired build's advisory cannot establish current exposure. |
| W10 | 1 | Unknown collection scope stays visible. |

**Effect on the queue and evidence.** Fixed cases matched exact observed successful object sets and outcome counts at 22/22 checkpoints. Replaying all ten deliveries added zero queue updates. All saved snapshots matched on replay. The engine made zero assertions in each of five prohibited categories across 22 checkpoints (operator identity, exploitation, theft, client delivery and zero-day identification). There were **0 failures in 165 citation checks**. Each check examines one reference group for a claim, link or work item, or verifies the complete path on a positive example. This tests presence and visibility, with additional checks for path membership and W6 conflicts. Semantic validity of every citation would require independent review.

## How the comparisons work

The [host evaluator](../../scripts/benchmark.py) keeps expected outcomes outside the [isolated runner](../../backend/tests/replay_lab.py). The runner receives fixture bytes, opaque bundle identifiers, cutoffs and workspace options. All three methods use observations whose occurrence and availability are at or before the cutoff. These fixtures have at most one candidate web/object pair per cutoff. The baselines predict only whether the pair links.

- **Temporal** accepts an allowed edge event within three seconds of the operation. It links too early in W1, mistakes the different ID in W2 for a match and keeps the W6 link after the contradiction.
- **Exact** requires an allowed edge event, a unique edge-to-gateway and interaction-to-application mapping, a nonempty matching SDK and service request ID and matching account, role, region, action, bucket and key. It omits clock, producer trust and deployment checks.
- **Engine** applies the [policy](../../config/lab-policy.json), including trust, context, clock tolerance, active deployment and conflict handling. Expected claim IDs are required categories, not an exhaustive list. Separate forbidden categories and cross-workspace checks constrain additional observations.

Each seed replaces dataset and record identifiers and consistently remaps shared join values. Rows are permuted where possible. The single-record W10 cannot change order. Redelivery repeats every input. Two W1 variants omit the gateway or deployment respectively. The temporal rule links both. Exact links only the missing-deployment variant. A W5 variation creates two simultaneous independent critical alerts and checks they produce two distinct review items. All four challenge checkpoints passed. During evaluator development a source alert was indexed by record ID instead of its producer and vendor alert ID. The [regression test](../../tests/test_benchmark.py) checks deduplication using the latter. This grading correction left the frozen engine unchanged.

## Independent technical exercise

One separate automated author prepared a private variation from the schema and fictional policy before the implementation was complete. After freezing the candidate, the evaluator mounted only the input bundle in an isolated test database and saved its first outputs before opening the assessment. The input digest matched. All three policy cutoffs contained precisely the expected source records. All claim citations resolved to visible observations. Replay preserved the reports and queue. There were no premature uses of a late outcome, unsupported success links, or assertions of exploitation or transfer.

**Limitation found.** The independent assessment requested parallel follow-up for two operations. The engine kept the outcomes distinct but offered a single primary next step. Its route escalation policy is narrower than the author's recommendation to escalate an unresolved attempt. The [handoff guide](../runbooks/handoffs.md#keep-separate-operations-in-the-handoff) now calls out both follow-ups. We left the policy and first output intact. This is one technical observation, outside the benchmark denominators. The disclosed exercise is retired from blind testing. The private inputs, answers and raw reports are excluded from distribution.

**Human evaluation is pending.** Zero participants and zero trials were recorded. Accuracy, paired times, timeouts and time savings for people are unavailable. No external endorsements or quotes were collected. See the [facilitator guide](review.md) for counterbalancing, privacy and scoring.

## Reproduce the public results

Use this checkout containing the evaluator and a clean working tree. The engine snapshot predates the evaluator. [Candidate 35ad2af](https://github.com/lamezati-sudo/Cyber-Analyst/commit/35ad2af0a605310ca3de0d71bccdef07bb6047f6) pins policy-v1, triage-1, web-cloud-3, schema 010, both fixture families and the expected keys. The manifest records 15 Git tree or file IDs, the test laptop and runtime versions. The [M1 input manifest](m1-inputs.json) retains 14 original entries and pins a new application tree for the additional delivery source names in `SourceHealth`, plus four identity inputs. The [M2 manifest](m2-inputs.json) extends those 19 entries with the endpoint module, generator, catalog and fixtures, and updates the source-health type for these feeds. The [M3 manifest](m3-inputs.json) retains 21 of those 23 entries, updates the API and browser trees and adds the rule engine, detection benchmark and policy. The [M4 manifest](m4-inputs.json) updates the API, detection, migration and browser trees for schema 011. The [W2 follow-up manifest](w2-inputs.json) updates the browser tree and adds a separate fictional control. The current command checks 27 inputs. The control exercises the checklist separately and contributes no benchmark pairs. The [separate detection results](detection-results.json) use their own cases and rule version. For the original release candidate, use [ffcfe41](https://github.com/lamezati-sudo/Cyber-Analyst/commit/ffcfe41d3f8a475042812e4381692b268d24e1c5) and its 15-entry check. Run from the root with Git, Python 3.14 and Docker Compose using Linux containers.

~~~sh
python scripts/setup_lab.py
python scripts/check_candidate.py
python scripts/score.py --check
python scripts/benchmark.py --check
python scripts/benchmark.py --check
~~~

Each benchmark starts a unique Compose project and empty temporary PostgreSQL database and tears it down. The two measured runs produced identical deterministic content and run ID `01fa424143fc00aec712e6dbf84c9c70bd9522a07506fdf1bd894cbcd822de6a`. Inspect `cases[].checkpoints` for expected and actual claims, unresolved categories, observed outcomes, predictions and errors. Group counts are in `groups`. A mismatch exits unsuccessfully. Maintainers can regenerate the artifacts with `python scripts/benchmark.py --record --commit 35ad2af0a605310ca3de0d71bccdef07bb6047f6` after verifying the frozen inputs. This overwrites the two report files.

[Timing measurements](timings.json) are excluded from the content comparison. For per-phase laptop measurements see the [100-event profile](security-review.md#bounded-laptop-measurement). The [source matrix](../support-matrix.md) describes unsupported inputs. The lab cannot infer packet contents, human identity, client bytes, general cloud activity, CVE applicability or compromise from these fixtures. Native-format objects without decisive outcome fields may stay unknown. The benchmark uses synthetic interchange records and does not validate live provider coverage.
