# Take over a NovaBank investigation

**Question for the incoming analyst**

A device started an unusual process just before a reporting role read 24 objects. Which connections can you prove, and what should the next shift verify?

This exercise uses fictional identities and offline records. No process is started on an endpoint. No cloud, directory or network credentials are needed.

## Prepare the workspace

Use the [local lab setup](local-lab.md) to create the local environment file once. Keep existing credentials when upgrading. Back up persistent lab data before applying migrations. Run these commands from the repository root.

~~~sh
docker compose up --build -d web
docker compose --profile tools build importer
python scripts/detection_lab.py --demo
python scripts/detection_lab.py --case 13
~~~

Enter the local north password when prompted. The bootstrap applies migration 011. Both imports are repeatable. Re-run the corresponding import for earlier detection snapshots to populate their indexes. The web queue and earlier source summaries retain their original workflows. Explore searches published detection exercises and the NovaBank bundle. It does not search live systems.

For a second analyst run `python scripts/enroll_partner.py` once. This uses the local bootstrap service and a separate 24–128 character password entered at the prompt. The account is `relief` (Sam Rivera) in NovaBank Lab. It has analyst access to the entire demo workspace. Existing accounts cannot be overwritten. A single analyst can use all the screens without this optional account. The Harbor reader stays separate.

## Start with the identity

1. Sign in as `north`, open **Explore**, choose **Account or session**, enter `Asha` and select **Search**. Keep January 4, 2027 from 01:00 until 03:00 UTC. Open **Detection run NovaBank**.
2. **Overview** shows five derived findings. Open R2 to see the threshold, observed volume and evidence. R1 reflects the schedule. R3, R4 and R5 describe related local observations. The two sensors record one outbound flow.
3. **Entities** lets you inspect Asha and related identifiers. **Graph** shows individual connections and their direction. Select an edge for its method, supporting records, confidence, validity and conflicts. Use **Follow** to focus on one node. Select a record to open its normalized fields and redacted source excerpt.
4. **Timeline** orders evidence by event time. Narrow by feed, event type, entity, linked severity, confidence or search matches. Select type `object`. Inspect C1 and C25, including the credential alias, session, request ID, bucket, key and separate outcomes. Select a linked field to search again within the same time range.
5. **Health** reports the saved feeds, per-minute counts, last receipt and missing coverage. This is the state of bounded synthetic exports. Invalid input aborts a publication. No continuous connector, failed-sync history or provider availability is implied.
6. **Case** lets you save the original search with the pinned analysis. Enter a title, description, severity, owner, team, status, note and next steps. Cite E1, I1, M3, T1, C1 and C25. Add the Sysmon and Zeek references from R4 for the local lead. Assign Sam Rivera if enrolled. Click **Create case**. Unsaved edits are local to the open investigation.
7. Sign out. Sign in as `relief` and select the title under **Workspace cases**. Verify the original search and citations in revision 1. Check the same evidence in **Graph** and **Timeline**. Update status, add a note and save a revision. Open both entries in **Audit history**. Closing requires a conclusion. A concurrent stale save returns 409. Copy your draft before reloading.

### Search examples

| Start from | Exact identifier | What to inspect |
|---|---|---|
| IP address | `10.22.0.15` | DHCP lease, sensor and endpoint observations |
| Device | `laptop-15` or `LAPTOP-15.lab.invalid` | Registration or Sysmon records |
| Account or session | `Asha` or `K7` | Historical binding or credential observations |
| Source event | `C1` or `811` | Source reference or Sysmon record ID |
| Alert | `R5` or the finding ID | Supporting observations for a derived finding |
| Cloud resource | `s3://fictional-report-store/reports/01.csv` | Matching bucket and object |

Search is exact after trimming and case folding. Inspect original case-sensitive object names in evidence. The interval includes its start and excludes its end. Maximum duration is 31 days. Alert hits use supporting event times. The timeline keeps other events in the window for context. The evidence panel flags support outside the window. Saved totals cover the complete analysis. Workspace cases are listed across all time so a narrow filter cannot hide assigned work. The display timezone selector changes rendering, while search bounds stay UTC.

## Example handoff

| Decision | Evidence | Limit |
|---|---|---|
| Asha signed in from a registered device at 02:11 UTC. | E1 and I1 agree on tenant and device ID during the registration interval. E2 shares the public address 192.0.2.64. | Public egress cannot distinguish the two sign-ins. |
| The local process deserves review. | Creation records 810 and 811 show DocumentReader.exe followed by UnlistedViewer.exe. Record 812 and Zeek corroborate a connection from 10.22.0.15 port 51920 to 198.51.100.52 port 443, 400 ms apart. DNS observed archive.example.invalid. | DNS is context. Process ownership of the DNS request is unproven. |
| Asha's account is supported at issuance. | T1 and historical mapping M3 bind the subject at 02:12. The session for role Reports used alias K7. T1 arrived at 02:23. | No request-bound device proof or proof of the operator. |
| Object activity crossed the threshold. | Selector H1 covers the bucket. C1–C24 record successful GetObject requests for reports/01.csv through reports/24.csv. C25–C28 were denied. | A successful request cannot establish full delivery or theft. |
| The available policy evidence is limited. | The trust record R1 and bucket snapshot B1 supply configured access context. The schedule finding also uses the label R1 in a separate namespace. | Effective permissions remain unresolved. |

**Next shift** should verify the export schedule, reconcile object names with the job manifest, check the four denials separately and request device-bound session evidence. Preserve the endpoint lead independently until stronger evidence exists.

**Control exercise** — Open **Detection run 13**. Ticket J1 matches the role, prefix, volume and schedule. Keep the burst visible and consider the approved explanation. The ticket does not close a case or establish compromise. P14 separately tests a laptop with no verified device-to-sign-in registration.

## Implementation and verification

The [projection](../../backend/detection/explore.py) builds records and edges from parsed synthetic inputs. The [migration](../../backend/migrations/versions/011_investigations.py) adds three tables. Indexed lookups use workspace, kind, normalized term and event time. File publication and index insertion share one transaction. Original excerpts are allowlisted and carry a digest of the parser's source bytes. Full credentials, command lines and local file paths are excluded.

The [API](../../backend/app/explorer.py) requires an active analyst or admin and checks the workspace. `GET /api/v1/investigations` takes `kind`, `term`, `start` and `end`. `GET /api/v1/investigations/{dataset}` retrieves the bounded published file and history. Same-origin `POST /api/v1/investigations/{dataset}/revisions` validates the analysis, owner, original query, previous revision and record references. A case is scoped by workspace, dataset, analysis and case ID. Each revision stores a complete snapshot, author and timestamp. Team labels organize work within the workspace. They do not grant access. The application roles cannot update, delete or truncate the history. Database administrators remain trusted.

Run `python -m unittest discover -s tests -p test_investigations.py` for the offline checks. The [stack workflow](../../.github/workflows/ci.yml) runs the [cross-workspace check](../../scripts/check_detections.py), [two-account API exercise](../../scripts/check_investigations.py), [browser handoff](../../frontend/investigations-smoke.mjs) and restore verification in a fresh disposable project. These automated tests do not measure analyst performance.
