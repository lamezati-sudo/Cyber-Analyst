# One connection, two observers

Evidence available by 2027-01-04 02:23 UTC.

## Endpoint lead

Zeek observed 2 connections. Sysmon recorded 1 network events. The sources corroborate 1 flow(s).

- Inventory lists Asha for laptop-15. Device evidence includes dhcp-7a348473749f860b328a, inventory-c6346c4f1304139b5a0b.
- DocumentReader.exe started UnlistedViewer.exe (sysmon-2962bb4b2f04ee79d2dd). File events for the process include sysmon-92d7fe49590c7eeab4da.
- sysmon-db1154c442924f20b409 and conn-546b0229f0f42c4ecb38 describe the same outbound TCP flow from 10.22.0.15 port 51920 to 198.51.100.52 port 443.
- The start times differ by 400 ms within a 2000 ms limit. Internal sensor coverage comes from sensor-9bf06941c570f7e0dcaa.
- Prior DNS context includes dns-e6f0af8e3191ae012648. DNS alone cannot identify the originating process.

## Separate cloud investigation

The account at issuance is **Ben** (historical_binding). The S3 evidence covers 24 distinct successful keys, 4 denials and 0 unknown outcomes.
Cloud session evidence includes T1, M1.
The listed egress address also appears on Entra sign-ins. Multiple clients can share it.

No device-bound request links this flow to the cloud credential. The operator, exact sign-in, endpoint behind the S3 requests and completed delivery remain unknown.
Check a trusted device-side request receipt against the cloud request ID before linking the investigations.
