# Which account received the cloud session?

At 02:18 UTC two sign-ins share one public address. A Reports credential appears on 28 object requests. Which account did the issuer bind to that credential at 02:12? Try the first cutoff before reading the [four handoffs](../evaluation/identity-handoffs.md).

## Try the exercise

Use Python 3.11 or later from the repository root. The public exercise runs offline with the standard library. All records are fictional. The CLI accepts only the pinned local exercise. No live credentials, API calls, upload service or application changes are needed.

~~~sh
python -m backend.identity --through 2027-01-04T02:18:00Z
python -m backend.identity
python -m backend.identity --json
python -m benchmarks.identity.generate --check
python -m benchmarks.identity.score
~~~

The first command reads only the pages available at that time. The second shows all four handoffs. JSON includes the visible evidence index, arrival times, per-request policy context, conflicting mappings and links from each session to the exact object records. All times are UTC. Find the original records by looking up the short references in the [operator catalog](../../config/identity.json) and opening the named [export](../../fixtures/identity/). After an authenticated save, the browser Sources page shows delivery counts and lag for all seven feeds. The four identity decisions are available through the CLI.

| Cutoff | What changed | Defensible conclusion |
|---|---|---|
| 02:18 | E1 and E2 share an address. C1–C28 show one credential alias, K7. | Obtain its issuance event. Shared egress and a plausible directory mapping cannot identify the account. |
| 02:23 | T1 arrives eleven minutes after issuance. M1 covers the issue time. | Issuer L and persistent subject S2 support Ben's directory account. |
| 02:31 | M2 covers the same interval and identifies Asha's account. | Withdraw the account claim. The session and S3 observations remain supported. |
| 02:35 | The issuer's historical audit A1 explicitly confirms M1 and supersedes M2 for this subject. | Restore Ben's account at issuance. Retain the conflict and earlier handoffs. |

All four revisions retain 24 distinct successful bucket/key pairs and four denials. The person operating the credential, endpoint, exact sign-in and complete delivery remain unknown. The next useful evidence would bind a specific session to device-side activity or independently confirm delivery.

## Save and retrieve the same decisions

Follow the [Docker setup](../../README.md#start-the-local-lab) first. Build the importer and run the following commands. Enter the local north analyst password only at the prompt. Each invocation reads credentials from standard input inside the container. The south reader cannot use the archive.

~~~sh
docker compose --profile tools build importer
python scripts/identity_lab.py save --through 2027-01-04T02:23:00Z
python scripts/identity_lab.py save
python scripts/identity_lab.py show --through 2027-01-04T02:23:00Z
python scripts/identity_lab.py show --json
~~~

A save appends available revisions in one transaction. The default view prints the last selected Markdown report. JSON returns every saved handoff through the selected cutoff. The final two commands read stored Markdown and decisions without reinterpreting the sources. A missing revision fails closed. Compare revision two before and after revision four.

The [archive](../../backend/identity/archive.py) uses schema 010, existing membership checks and an organization-scoped dataset. It mounts the identity module and data read-only in the importer. It records a run with catalog and digests, canonical source rows in restricted storage, normalized times and references, input versions, decision snapshots and an access audit. Replay appends an import receipt and access records without duplicating evidence or replacing decisions. Original page files remain the byte-level source. Changed contents under a previously stored ID stop the transaction. Review the source offline and version a new dataset for changed inputs. This path does not publish into the web queue.

## Source and trust boundaries

The [decoder](../../backend/identity/sources.py) accepts at most 64 pages, 500 rows per page, 1,000 total records and 2,000,000 total source bytes. It rejects duplicate JSON keys, inconsistent source IDs, unrecognized versions, unpinned bytes, partial Graph pages and event times after receipt. Catalog labels are citation aliases. Source type, tenant, timestamps of receipt and authority come from the separately maintained local catalog. Whoever controls that catalog controls trust. A digest detects changed bytes and does not authenticate an issuer. Never substitute real exports or tokens into this public lab.

- **AWS federation.** The supported model is [Microsoft Entra AWS Single-Account Access](https://learn.microsoft.com/en-us/entra/identity/saas-apps/amazon-web-service-tutorial) with direct SAML to [AWS STS AssumeRoleWithSAML](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithSAML.html). The mapping source is a lab requirement. A persistent, issuer-scoped subject and time-valid mapping must be established independently. An actual deployment can use a transient or differently configured subject. IAM Identity Center, intermediary role chains and cross-directory federation are outside this model.
- **CloudTrail.** Read uncompressed Records envelopes, versions 1.07–1.11. Management records provide context. Only a successful direct SAML issuance with matching session evidence can support this path. Compare the temporary ID in [STS response elements](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html) with the S3 event's [identity fields](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html). The adapter compares fingerprints of well-formed temporary IDs. It never exports key IDs, assertions, secret keys or session tokens in reports. The AWS documentation example identifier in the fixtures is fictional.
- **Session scope.** Require one matching issuance, the configured role-owning account, role ARN, in-account SAML provider, assumed-role ARN and principal, session creation at issuance, and each request in the half-open lifetime from issue until expiry, bounded to twelve hours. The S3 recipient account can differ. Blank keys, reused names, partial matches and collisions do not establish a global account. No join uses IP, UPN or just elapsed time.
- **S3 outcomes.** Only GetObject data events count. The trusted synthetic catalog separately confirms successful event IDs. Missing errors alone leave outcomes unknown. Explicit access denials remain separate. A management event cannot close a coverage gap. [S3 data events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html) require configuration and can incur charges.
- **Microsoft Graph.** Model v1.0 [sign-in](https://learn.microsoft.com/en-us/graph/api/signin-list?view=graph-rest-1.0) and [directory audit](https://learn.microsoft.com/en-us/graph/api/directoryaudit-list?view=graph-rest-1.0) value arrays. Decode user, application, address, device and correlation fields where present, sign-in status, activity, actor and audit target IDs. Neither feed can declare itself an authoritative binding. Directory audit D1 and issuer audit A1 have different powers.
- **Historical binding.** Equal-authority mapping exports require the same directory tenant, provider, issuer and subject. Apply validFrom inclusive and validTo exclusive at issuance. An issuer resolution must reference both applicable mapping IDs, identify the winning account and postdate the evidence it reconciles. Contradictory resolutions or a remaining disagreement keep the account conflicted. Late arrivals cannot alter an earlier cutoff.
- **Policy context.** [Bucket policies and role trust](../../backend/identity/policy.py) are dated snapshots. Test the bucket policy at each read and trust at issuance. Accept 2012-10-17 documents with 1–32 statements, exact role or federated principal, a single GetObject action with exact object or trailing prefix wildcard, or AssumeRoleWithSAML with optional exact SAML audience equality. Show explicit deny, allow or no match within the slice. Missing or overlapping intervals have separate states. Other conditions, actions, principals and policy constructs remain unsupported. An observed STS session can stand even with missing policy history. [AWS trust](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_saml.html) and [effective permissions](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html) are separate. Organizational controls, boundaries, session policies, ACLs and encryption permissions are outside the snapshot. Never infer total access.

## Verify the controls

The [generator](../../benchmarks/identity/generate.py) creates the public inputs. The [scorer](../../benchmarks/identity/score.py) keeps case names and expected outcomes outside the engine. P01 and P02 share the same visible bytes, timestamps, filenames and ordering. P03–P05 cover delayed support, contradiction and restoration. P06 changes the subject and account. P07 changes the issuer, P08 moves the mapping past issuance and P09 removes both key IDs and reuses one session name. These synthetic controls cannot estimate production accuracy.

[Unit tests](../../tests/test_identity.py) exercise malformed data, omissions, authority, intervals, policy limits, conflicting evidence and redaction. The [CI archive check](../../scripts/check_identity.py) runs against the disposable stack, tests reader denial, compares saved and offline handoffs, and verifies counts after replay. No provider tenant, live collector or production authorization has been tested.
