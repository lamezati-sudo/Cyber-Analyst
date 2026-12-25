# Can two sensors identify who used a cloud credential?

A document reader launches an unfamiliar viewer on a laptop. Windows logs an outbound connection. An internal network sensor sees a matching flow 400 milliseconds later. Two directory accounts signed in through the same public address. Which claims can an analyst defend?

## Run P14 offline

From the repository root, use Python 3.11 or later. No agent installation, provider account or network access is needed. All names, addresses and activity are fictional. The viewer is just a string in a fixture.

~~~sh
python -m backend.endpoint
python -m backend.endpoint --json
python -m backend.endpoint --through 2027-01-04T02:31:00Z
python -m benchmarks.endpoint.generate --check
python -m benchmarks.endpoint.score
~~~

Compare the default [02:23 handoff](../evaluation/endpoint-handoff.md) with the [identity timeline](../evaluation/identity-handoffs.md). At 02:23 the directory binding supports Ben's account at issuance. At 02:31 the conflicting account history withdraws that conclusion. The endpoint evidence stays the same. The exercise also supports 02:18 and 02:35 on the same date. JSON contains separate local, cloud and relationship sections.

| Observation | What it supports | What remains open |
|---|---|---|
| [Sysmon](../../fixtures/endpoint/windows.jsonl) records 810–813 | A parent and child, an outbound connection and a file event for the child | Whether the viewer was harmful or used interactively |
| [Lease](../../fixtures/endpoint/leases.jsonl), [inventory](../../fixtures/endpoint/inventory.jsonl) and [coverage](../../fixtures/endpoint/coverage.jsonl) | The private address maps to laptop-15 in the office zone at both observation times. Asha is the listed owner. | Who was operating the device |
| [Zeek connection](../../fixtures/endpoint/conn.jsonl) and [DNS](../../fixtures/endpoint/dns.jsonl) | One connection corroborates Sysmon. A recent answer contains its destination. The earlier connection has no matching process observation. | Which process issued the DNS query, the HTTPS path and content |
| [STS](../../fixtures/identity/session.json) and [S3](../../fixtures/identity/access.json) | The independent cloud case contains 24 distinct successful keys and four denials | A device-side request receipt tying the cloud operation to this process, the human operator and completed delivery |

The shared address is contextual. The engine never uses it to identify the device behind an S3 request. The [P14 check](../../benchmarks/endpoint/score.py) compares the full cloud decision against a separate run of the identity engine with no endpoint inputs. A focused [test](../../tests/test_endpoint.py) also places the same egress address in both STS and S3 records.

## Save, interrupt and replay

Follow [local setup](../../README.md#start-the-local-lab). Rebuild the API and importer after upgrading from M1 so the browser recognizes the new source names. Use the local north analyst password at each prompt. The commands below do not reset existing storage.

~~~sh
docker compose up --build -d web
docker compose --profile tools build importer
python scripts/endpoint_lab.py save --pause 6
python scripts/endpoint_lab.py save
python scripts/endpoint_lab.py save --through 2027-01-04T02:31:00Z
python scripts/endpoint_lab.py show
python scripts/endpoint_lab.py show --through 2027-01-04T02:31:00Z --json
~~~

On a fresh M2 dataset the first command that saves data pauses after seven rows, midway through the Windows file. No new handoff is available yet. The second save resumes at the next complete line. The rotated file repeats one connection, so eleven delivered lines yield ten distinct observations. Previously committed batches are skipped. The pause counts newly committed batches only. The default show reads the stored 02:23 handoff even after the second cutoff is saved.

Open **Sources** in the north workspace to see accepted counts for connections (2), DNS (1), DHCP (1), Sysmon (4), inventory (1) and sensor coverage (1). The panel shows the last batch checkpoint. Its general coverage warning is intentional. Delivered observations do not prove complete collection. The CLI reports the applicable sensor interval for a match. The web queue does not publish endpoint decisions yet.

## Evidence contracts and boundaries

- **Zeek.** The [adapter](../../backend/endpoint/sources.py) reads bounded JSON Lines. It uses the [connection](https://docs.zeek.org/en/current/logs/conn.html) UID and directed origin and responder tuple, the [DNS](https://docs.zeek.org/en/current/logs/dns.html) transaction, query and answers, and optional [DHCP](https://docs.zeek.org/en/current/scripts/base/protocols/dhcp/main.zeek.html) observations. Each line retains its source and network zone. For this lab only, an ACK without NAK, an assigned address, a MAC and a positive lease duration establish a candidate lease from the recorded timestamp. An incomplete observation remains evidence without supplying a binding. An explicit dated inventory address can stand alone without DHCP.
- **Windows.** The synthetic JSON representation uses System and EventData objects, the Sysmon provider, operational channel and a computer matched to the operator's endpoint ID. [Sysmon Event ID 3](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) requires collection to be enabled. An absent network event cannot prove inactivity. Process GUIDs are scoped by endpoint and zone. Image and available process IDs must agree. IDs 1 and 11 supply process and file context. The exact original line stays in restricted source storage. Reports omit command lines, target paths, process GUIDs and credential identifiers.
- **Device attribution.** The [matcher](../../backend/endpoint/replay.py) checks inclusive starts and exclusive ends at both event times. It requires one consistent endpoint and the same supporting lease and inventory records. Public addresses, overlapping incompatible leases, reassignment across the pair and missing inventory prevent a match. A shared host can support a device-level link while the owner stays unknown. An owner never becomes an operator.
- **Flow attribution.** Require an enabled, outbound event from a unique previously created process, a covered internal sensor in the same zone, matching source and destination IPs and ports, TCP or UDP, and start times within two seconds. The skew allowance is a lab assumption. Reject uncertain direction and ambiguous pairings. Proxy, VPN, egress and unknown placement lack the internal observation required here. A successful answer from the same sensor and device within the preceding minute can provide context only. These controls do not model NAT translation or proxy chains.
- **Integrity and progress.** The [trusted catalog](../../config/endpoint.json) names streams, delivery times, sensor scope, generations and file digests. It is local configuration, not a signed statement. A generation follows the file on rename. Rotation uses a new generation. Each completed batch stores a line count, byte offset and digest of the consumed prefix in the same transaction as the observations. Each read checks the bounded file and consumed prefix, then parses only new lines. An unfinished final line cannot advance the cursor. A rewritten prefix, malformed record or conflicting source ID stops the import. Keep the prior generation available and investigate the conflicting export before resuming. Replacing the catalog or a device history requires a reviewed dataset version.
- **Limits.** At most 32 streams, 4 MiB of source input, 1,000 delivered rows and 64 KiB per line. This is a local lab for pinned, fictional exports. There is no live packet capture, Windows service, binary EVTX ingestion, network scanner or automatic response. Do not add real exports or personal information to the repository.

The [database check](../../scripts/check_endpoint.py) exercises interruption, duplicate delivery, authorization and source-health responses in an isolated CI project. The [adapter tests](../../tests/test_endpoint_sources.py) cover rotation, corruption, incomplete lines and provider fields. The [correlation tests](../../tests/test_endpoint.py) vary attribution evidence, order, times, direction and competing observations.
