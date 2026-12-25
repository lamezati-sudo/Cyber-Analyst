# Security policy

Cyber-Analyst is a local preview for fictional evidence on a trusted single-user computer. Keep the service bound to IPv4 loopback. The current development branch is the reference for reproducing reports. No supported production release or patch timetable has been established.

## Report privately

For possible cross-workspace access, secret exposure, overwritten history or unintended execution, stop the exercise and avoid posting details in a public issue, pull request or discussion.

1. If this repository shows **Security → Report a vulnerability**, use that private reporting option.
2. If the option is unavailable, request a private reporting channel from the maintainer. A public request should contain only a request for a contact method. Withhold the details until a private channel is available.
3. Include the commit, platform, affected component, required role, observed behavior, expected boundary, impact and minimal steps using fictional data. Identify any potentially exposed information by category. Omit credentials, tokens, raw logs and real evidence.

Use a disposable local project you control. Avoid testing against public services, other users’ systems or real data. If a credential was exposed, revoke or rotate it at its source. Editing a local environment file alone cannot rotate a database password.

## Local protections and limits

- Account access and workspace membership are checked in the application. Docker operators and database owners have broad access to the lab.
- The web app uses unencrypted local HTTP. Avoid forwarding, tunnels, public ingress and untrusted shared hosts. Sign out when finished.
- The database volume persists original records, quarantine, notes, decisions, audit history and reports. Stopping containers leaves this data in place. Keep local credentials and downloads private.
- Use a harmless opaque marker to demonstrate disclosure in a synthetic reproduction. A saved note is visible to authorized colleagues in its workspace. Its free text should be absent from the redacted handoff.

See the [threat model](docs/threat-model.md), [tested boundaries and limitations](docs/evaluation/security-review.md), [handoff disclosure rules](docs/runbooks/handoffs.md#disclosure-boundary) and [local recovery instructions](docs/runbooks/local-lab.md#operation-and-recovery).
