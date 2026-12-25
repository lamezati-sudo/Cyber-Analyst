# Investigate a web request and a cloud read

A firewall counted a rule match on the summary route. The final decision allowed the request. The statements bucket then recorded a successful read. Which evidence would let an analyst attribute that read to the request?

Try two synthetic datasets. They show the same records through 10:07 UTC. Only the trace delivered at 10:08 distinguishes them. Use the [recorded CLI transcript](../evaluation/first-investigation.txt) to check your results.

## Run the investigation

From the repository root, start Docker with Linux containers. On Ubuntu use `python3`. On Windows see the [local setup](local-lab.md) if Docker is missing from your path. Keep the existing local credentials and database volume when upgrading.

~~~sh
python scripts/setup_lab.py
docker compose up --build -d web
docker compose --profile tools build importer
docker compose run --rm --no-deps importer --user north import afa2e416834b5d60
~~~

Enter the generated north password privately at each prompt. Copy the returned `dataset_id` UUID into the following commands in place of DATASET_UUID. The 16-character directory name selects input files only. The UUID selects the stored workspace dataset.

~~~sh
docker compose run --rm --no-deps importer --user north case DATASET_UUID --as-of 2027-01-04T10:07:00Z
docker compose run --rm --no-deps importer --user north case DATASET_UUID --as-of 2027-01-04T10:08:00Z
docker compose run --rm --no-deps importer --user north case DATASET_UUID --checkpoints --json
~~~

The first command should leave the path unresolved. The second should recommend review. The third prints an array of all three reports. A single cutoff with `--json` also returns an array. Use `--as-of` with an explicit UTC offset or `--checkpoints` with the three configured dates. For a new scenario date, supply its own cutoff.

Run the same import and case commands for each directory below. Replaying the same input preserves the existing source records. Use the UUID returned for each dataset independently.

| Input directory | What to look for at 10:08 UTC |
|---|---|
| `afa2e416834b5d60` | W1 has one supported read and one escalation. The summary route should never call GetObject on statements. Request the authorization decision and response or egress evidence. |
| `569fc6a88dab3247` | W2 reaches the application but the SDK request ID differs. Keep the independent read visible and look for another attempt. |
| `cc7da5962140f2ae` | W3 has a firewall block. Investigate the separate cloud read without attributing it to the blocked request. |
| `3d28ef10c64185bb` | W4 has one linked attempt and a denial. The visible sample contains no successful reads. |

Each result lists the source references available at that cutoff. Match a claim's producer and source ID to its raw reference. Inspect that UUID with the [protected inspection command](evidence-import.md#follow-a-record). The output gives a digest, import run, record position and parser metadata. The CLI omits original evidence bytes by default. The browser currently displays the dataset catalog.

## How the decision works

The [policy](../../config/lab-policy.json) is operator-controlled and applies to NovaBank Lab. The CLI checks current membership and requires an analyst or administrator. The policy is fixed for these synthetic scenarios. Every saved analysis contains a copy. Input data cannot select a different organization, change the policy or grant a producer trust.

- **Visibility.** Both event time and simulated availability must be at or before the cutoff. The loader pins each source record to its original parser version. The scorer cannot see the benchmark answers. A later observation can change the result only at a cutoff that includes it.
- **SDK to S3.** Require a nonblank service request ID and equal account, region, role, action, bucket and exact key. The cloud event identifier remains separate. Similar objects and nearby timestamps supply review candidates only. Matching across sources uses the signed time difference in either direction, with a default absolute tolerance of three seconds.
- **Application to gateway.** Require a trusted gateway, interaction ID, matching service, environment and build, and a unique deployment valid at both event times. A deployment includes its start and excludes its end. One interaction can make multiple SDK attempts. Each attempt is checked separately.
- **Edge to gateway.** Require the final allow decision, scoped service and environment and a unique trusted mapping for the host request identifier. A counted rule can coexist with a block. A conflicting mapping prevents attribution. An explicitly recorded SDK route must agree with the edge route.
- **Timing.** This lab uses the same configurable tolerance for all three adjacent pairs. The displayed candidate windows are half-open. The upper bound adds one microsecond to include a match exactly at the positive tolerance. This setting never extends visibility. Real request durations and clock drift need separate validation before use outside this exercise.
- **Outcome.** Distinguish successful reads, denials, failures and unknowns. A supported relationship establishes an attempt. Only an explicit successful outcome can count as a linked read. Count distinct successful bucket and key pairs separately. Each unexpected linked success is flagged for review. An independent alert retains its source priority even if the chain fails.

The report preserves rejected alternatives, the matched field names, reasons, rule version, validity windows, source warnings and the next evidence request. Its proposed time interval is a starting point for follow-up. Raw IDs are local to a database. Use scoped source IDs when comparing independent runs.

## Reproducibility and limits

Migration 004 stores scoped entities, observations, relationships and evidence references. Repeating an identical query reuses the same analysis. A snapshot covers one organization, dataset, cutoff, policy, rule version and set of observed records. The role can insert and read the graph. It cannot modify an earlier snapshot. The command is bounded to 1,000 visible events, 10,000 candidate relationships and 30,000 citations. A request beyond those limits fails without publishing a partial graph.

The report counts only visible accepted observations. It does not establish complete collection, transfer size, delivery to a client, exploitation, intent or theft. Consult [source health](evidence-import.md#check-source-health) for the current import state. Health describes the latest delivery and is excluded from historical reasoning. The starter exercise has a single web request of interest. Continue to [decision history and replay](revisions.md) for the additional replay limits and the W6 contradiction.

Run `docker compose --profile test run --build --rm test` for domain and PostgreSQL tests. The [host comparison](../../scripts/check_cases.py) runs in the disposable CI project after importing the synthetic examples. It checks all 12 checkpoints against the public evidence and decision contracts, compares the paired cases and verifies the checked-in transcript. The [randomized tests](../../backend/tests/test_cases.py) change dates, equivalent identifiers, file order, batch size and background activity. Separate [arrival tests](../../backend/tests/test_links.py) change when each source becomes visible. These repetitions test invariants across four scenarios and do not measure performance on operational incidents.
