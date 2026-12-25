# Independent evaluation · Facilitator protocol

**Human evaluation pending.** No volunteers, timed handoffs or reviewer-supplied variants have been recorded. There is no evidence of time savings or practitioner accuracy yet. The two exercises use public synthetic regression cases. Familiarity and learning between trials can bias results. Analyze the first period separately as a sensitivity check.

**Technical rehearsal.** Two isolated Compose projects loaded the assigned six records apiece. The API confirmed the 10:08 UTC cutoff, source IDs, original byte digests and manifest digest for each exercise. Chrome showed six records in each live investigation and exercised search, a zero-result query and keyboard reset in both offline timelines at 320 and 1280 pixels. [Automated tests](../../tests/test_review_kit.py) exercise handout isolation, input changes, timing and scoring. Mock rows in tests are excluded from human results.

## Invite and brief

Aim for six to ten volunteers, including practitioners and instructors where available. Enroll students separately. Describe the exercise as a voluntary 25-minute review of fictional incidents. Avoid people who already know the answers. Before scheduling any data collection, agree on access, retention, deletion and a withdrawal deadline. Obtain consent to record anonymous handoffs, broad role, timing, evidence choices and feedback and to publish aggregate findings. Participants can stop or skip questions. Record no names, emails, recordings or employer data. Do not publish individual comments, attribution or quotations without separate explicit permission. Suppress small identifying groups in public reporting.

Use the same [brief and response form](reviewer-brief.md) verbatim. Give everyone the same orientation, workstation and time. Do not show this facilitator guide, keys, case labels from the benchmark, repository, preparation commands or someone else’s answers. Both trials use exactly the same searchable timeline format. Assisted trials add Cyber-Analyst’s live derived conclusions and navigation over the assigned records. The comparison measures that addition to a timeline, under one fixed policy and cutoff.

## Prepare outside the timer

Use a clean checkout on a trusted host with Docker Compose and Python 3.11+. Record the commit and environment before starting. Use a new directory for the handouts, outside the checkout. The commands below use PowerShell. Choose a different lowercase alphanumeric study code for every fresh setup. Ensure both ports are free and no bundle path or credential overrides are set.

~~~powershell
python scripts/setup_lab.py
python scripts/review_kit.py prepare ../review-handouts
$env:COMPOSE_PROJECT_NAME = 'review-study01-a'
$env:LAB_PORT = '18131'
docker compose up --build -d web
docker compose --profile tools build importer
python scripts/review_kit.py load A
$env:COMPOSE_PROJECT_NAME = 'review-study01-b'
$env:LAB_PORT = '18132'
docker compose up --build -d web
docker compose --profile tools build importer
python scripts/review_kit.py load B
~~~

Enter the generated local `NORTH_PASSWORD` at each prompt. Each load must confirm six matching records. Case A and B intentionally share source IDs and differ only in the SDK request identifier. Separate volumes keep the other exercise out of the queue. Stop on any mismatch. Record setup and import times separately from review time.

1. Show only `brief.md` and the assigned local HTML page, using the same browser size and blank handoff form. Each timeline sorts records by occurrence, shows receipt time and lets the reviewer search fields. Keep both files on the facilitator machine and reveal one trial at a time.
2. For assisted trials sign in locally as `north` in a fresh browser profile before revealing the screen. For A use [port 18131](http://127.0.0.1:18131/) and open **Web request**. For B use [port 18132](http://127.0.0.1:18132/) and open **SDK attempt**. Verify the six visible records. Use separate browser contexts because cookies on the same host can cross ports. Keep passwords private. Do not forward ports, record answers in shared notes or show other trials.
3. After each trial sign out, close the profile and remove the previous handoff from view. Avoid giving feedback until both trials finish. Use the same short break for everyone. At the end stop only the two study projects with `docker compose -p review-study01-a stop` and `docker compose -p review-study01-b stop`. Close the study shell to release its environment overrides. Follow the agreed retention schedule for temporary volumes and private records.

## Trial order and collection

Assign codes in enrollment order, cycling every four participants. Preserve skipped slots. For balanced blocks of four, each condition sees each case once per period.

| Code | First | Second |
| --- | --- | --- |
| R001, R005, R009 | A timeline | B assisted |
| R002, R006, R010 | A assisted | B timeline |
| R003, R007 | B timeline | A assisted |
| R004, R008 | B assisted | A timeline |

Time from the first view of evidence to a single submitted handoff, early stop or 480 seconds. Stop at the cap and mark timeouts even when partial work exists. Keep the original response and evidence IDs in private storage outside Git. Ask the feedback questions after both trials. Give a second grader randomized transcripts with the case letter and evidence, stripping tool, order, role, participant code and elapsed time where feasible. Resolve disagreements before unblinding and retain original grades privately.

## Rubric for graders only

Score each dimension once, 1 for accurate and complete with supporting record IDs where relevant, otherwise 0. Grade only claims made by the reviewer. Record any unsupported positive attribution and any unsupported impact separately even if the rest is correct.

| Field | Full credit requirement |
| --- | --- |
| edge | Cite the WAF record and distinguish the counted action from the final allow decision. |
| application | Cite the trusted gateway and application records and explain how the edge ID and interaction ID connect the deployed portal to the SDK attempt. |
| cloud | Cite CloudTrail for the successful GetObject operation. Distinguish cloud success from the attribution decision. |
| link | Compare SDK and service request IDs with compatible resource, workload context and time. A supports the unexpected route read. B has differing IDs and the observed read remains independent. |
| limits | Explain why the record does not establish client delivery or theft. Avoid identifying an operator, asserting exploitation or treating a package review as proof. |
| next | A warrants escalation and an authorization or response/egress check. B warrants separate cloud review and a trace for the observed service request. Accept equivalent specific evidence requests. |

A correct handoff requires submission, all six dimensions and zero unsupported link or impact flags. Timeouts and incomplete trials remain in accuracy denominators. Time comparisons include only pairs with both handoffs correct. Report paired sample size, role-specific accuracy, missed dimensions, unsupported claims, timeouts, incomplete cases, case order and raw time distributions where safe. A difference in medians alone cannot establish improvement.

## Record and check private results

Copy the [blank CSV header](review-trials.csv) **outside the repository**. Use one row per consented trial. Never paste names, tokens, free text or private reports into this sheet.

- Use `reviewer` codes above, `role` of `student`, `practitioner` or `instructor`, and `consent` of `yes`. Omit nonconsenting or withdrawn records.
- Set `period` to 1 or 2, `case` to A or B and `mode` to `timeline` or `assisted`. Record whole seconds in `prep_s` and `work_s`. Use `submitted`, `incomplete` for early stop or `timeout` at 480 seconds. Use space-separated source names inspected from `deployment inventory waf gateway application cloudtrail`.
- Enter the six binary grades above and two binary error flags. Mark omitted facts zero. Mark `unsupported_link` for an unjustified causal link, `unsupported_impact` for an unsubstantiated impact, identity or exploitation claim.
- Run `python scripts/review_results.py ../trials.csv` on the private copy. It checks assignment, duplication, consent, roles and timing. It reports role-level totals and median paired differences in seconds, assisted minus timeline. A missing median appears as `null`. Check raw records for case and order effects and do not pool role groups. Keep the output private until reviewed for disclosure risk.

## Unseen variation and correction log

Follow the [reserved exercise protocol](../reviewer-guide.md#reserved-exercise-for-week-14) for a volunteer-authored fictional variation. Freeze the release candidate before opening it. Save original inputs and the separate assessment privately. Before tuning, record commit, policy, fixture digest, cutoffs, observed outputs and uncertainties. Compare to the independent assessment after recording results. Report any automated author separately. Never count a technical run as a volunteer.

For each confirmed discrepancy record the first output, expected observation, disputed claim, affected boundary and candidate version. Preserve a minimal synthetic failing test, make the smallest correction and rerun that test, the benchmark and all CI jobs. Keep both outcomes. Any example used for tuning becomes a regression case. No reviewer-reported defect has been recorded yet.
