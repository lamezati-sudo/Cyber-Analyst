# Five detection rules and 18 investigation cases

## Review an approved export

From the repository root, use Python 3.11 or newer. The default policy uses UTC and the offline demo needs no packages or services.

~~~sh
python -m benchmarks.detection.demo
python -m benchmarks.detection.demo --case 13 --json
python -m benchmarks.detection.score
~~~

In P13, T1 establishes which credential was issued. Historical mapping M1 supports Ben's account at issuance. Between 02:13 and 02:17 UTC the credential read 24 distinct keys successfully. That crosses the threshold of 20 in ten minutes. The activity was outside the configured schedule.

**Keep both findings.** J1 authorizes an export for the same role, bucket, prefix, time and volume. It plausibly explains the activity. Compare the job run and its output manifest with C1–C24. Investigate C25–C28 separately to see why those four requests were denied. A matching job ticket cannot identify the person at the keyboard, establish completed delivery or rule out misuse.

Use `--case 14` for all five rules. The endpoint pair and unusual destination support a local follow-up. No record ties that process to a cloud request. The report keeps that link unknown.

## Save and inspect a review

Start with the [local lab](local-lab.md) and its generated credentials. Rebuild from this checkout when upgrading.

~~~sh
docker compose up --build -d web
docker compose --profile tools build importer
python scripts/detection_lab.py --case 13
~~~

Enter the local north password at the prompt. Sign in to the lab as north, open **Datasets → Detection run 13 → Review detections** and expand the supporting records for R2. Select C1 to check the outcome and receipt time. Return to the list and search for `denied`. Expect four results. **Download review JSON** retrieves the full redacted review even with a filter active.

The analyst or admin session scopes `GET /api/v1/detections/{dataset_id}` to one workspace. Use the dataset UUID printed by the command. Append `?q=denied` to search reference, type, source or outcome, or `?ref=C1` for one exact reference. A missing reference returns 404. The server audits reads and saves. Replaying a slot checks its saved report and reuses its analysis. Changed reports require a new version or a fresh disposable lab. Database snapshots retain policy, decision state and evidence references. The browser gets the projection with the configuration digest. The CLI's offline JSON also shows the policy and detailed account reasoning.

Only synthetic fixtures are supported. This exercise does not ingest live traffic, send notifications, open cases or modify the earlier web queue. A missing source is a limitation on the claim. Counts refer only to observed requests.

## Rule and test matrix

The [policy](../../config/detection.json) and [engine](../../backend/detection/engine.py) use `triage-2.0`. Each finding carries severity, version, reason, exact references and a stable ID derived from the configuration, rule and supporting records. Times are stored in UTC. Evidence must have arrived by the cutoff. Test names below refer to [the rule tests](../../tests/test_detection.py). Every rule also has a positive and duplicate replay check in `test_all_positive_and_repeated`.

| Rule | Positive evidence | Negative and boundary controls | Missing or ambiguous evidence |
|---|---|---|---|
| R1 unusual time | P03, operations under a supported credential outside weekday 08:00–18:00 UTC | `test_schedule` checks a Sunday night shift, inclusive start and exclusive end. `test_dst` covers both New York fall folds and the spring jump. | P09 has no unique credential. P12 has no object observations. |
| R2 burst | P03, distinct successful bucket and key pairs per supported issuance in (t − 600 s, t]. Keep the peak per episode. | `test_threshold`, `test_rolling_event_time` and `test_credential_partition` check 19, 20, 21, configurable limits, equal keys across buckets, time expiry and credential separation. P10 tests retries. | P11 denials and P18 unknowns contribute no successes. P09 and P12 withhold attribution. |
| R3 process sequence | P14, configured parent and child images with same-device process identifiers and ordered creation | `test_parent_missing_and_administration` substitutes an ordinary administrative parent. | A missing or conflicting parent prevents the match. |
| R4 process to flow | P14, Sysmon creation and outbound connection match one internal Zeek observation by endpoint, zone, addresses, ports, protocol and time within two seconds. | `test_flow_incomplete_and_conflicting` changes address scope or introduces conflicting inventory. | Missing DHCP binding, collection, connection or sensor coverage prevents corroboration. |
| R5 related signals | P14, R3 child links to R4 with a separately configured unusual destination within five minutes. | `test_group_needs_independent_related_signal` changes the process, destination list or time budget. | Losing parent or network support prevents grouping. Two observations of one flow remain one flow. |

## Case matrix

Unless shown otherwise there are 28 requests, 24 successes on 24 distinct keys, four denials and zero unknowns. R1 includes attempts. R2 counts successes only. Account means the historical binding at issuance. No case asserts a human operator.

| Case | Account | Rules | Required observation |
|---|---|---|---|
| P01 | Unresolved | None | Shared egress cannot identify the credential recipient. Request issuance evidence. |
| P02 | Unresolved | None | Same input and decision as P01 despite different hidden histories. |
| P03 | Ben | R1, R2 | T1 arrives at 02:23 and M1 covers issuance. |
| P04 | Conflicted | R1, R2 | M2 contradicts M1. Withdraw account attribution. |
| P05 | Ben | R1, R2 | Issuer audit confirms M1 and supersedes M2. |
| P06 | Asha | R1, R2 | Independent historical binding for the alternate subject. |
| P07 | Unresolved | R1, R2 | Same subject in a different issuer namespace. |
| P08 | Unresolved | R1, R2 | Mapping starts after issuance. |
| P09 | Unresolved | None | Blank key and reused session name prevent a unique join. |
| P10 | Ben | R1, R2 | 30 requests, 26 successes, 24 keys, four denials, one burst after redelivery and retries. |
| P11 | Ben | R1 | 28 denials, zero successes and zero successful keys. |
| P12 | Ben | None | Selector excludes bucket. All object counts unknown. Issuance alone cannot show use. |
| P13 | Ben | R1, R2 | Matching J1 retained alongside the alert and denials. |
| P14 | Ben | R1–R5 | Endpoint remains a separate lead. |
| P15 | Unresolved in A | None in A | A sees P02 with 35 records. B sees P03 with 36 under matching local IDs. |
| P16 | Conflicted | R1, R2 | Reconstruct P02, P03 and P04 by receipt cutoff regardless of insertion order. |
| P17 | Ben | R1, R2 | Verified V1 shows 512 of 2,048 bytes for C1. Keep the key, withhold full transfer. |
| P18 | Ben | R1 | 19 confirmed keys, four denials and five unknown outcomes. |

## Reproduce the checks

Install `requirements.txt` for the full tests, including IANA time zones on Windows. Run `python -m unittest discover -s tests -p test_detection.py` and the scorer above. The [generator](../../benchmarks/detection/generate.py) supplies bounded evidence separately from the [answer key](../../benchmarks/detection/score.py). The engine receives no case number or seed. Verified successful outcomes are part of the synthetic source contract. An operation name alone cannot establish success.

The scorer compares [recorded results](../evaluation/detection-results.json) byte for byte. The 18 cases run unchanged and with two scoped identifier substitutions on the normalized inputs (seeds 19 and 47). All 54 runs are repeated with duplicate evidence. The plan specifies ten permutations without listing the values, so P16 uses seeds 0 through 9. Each order preserves arrival times and reproduces the 02:18, 02:23 and 02:31 UTC snapshots in all three suites, for 90 comparisons. Use `--record` only after reviewing an intentional change.

**P15 requires the full stack.** The [CI workflow](../../.github/workflows/ci.yml) runs [the database and HTTP checks](../../scripts/check_detections.py) and [Chrome checks](../../frontend/detections-smoke.mjs) in its disposable project. A temporary analyst in B saves P03. The fixture disables that account after use. A cannot see T1 in its report, search results, evidence lookup or JSON download. The offline scorer checks only A's expected projection.
