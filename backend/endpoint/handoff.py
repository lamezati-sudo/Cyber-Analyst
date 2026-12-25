"""Render only the allowlisted fields of a synthetic endpoint report."""

from backend.identity.sources import Row


def render(report: Row) -> str:
    local = report["local"]
    cloud = report["cloud"]
    s3 = cloud["s3"]
    binding = cloud["account_at_issuance"]
    processes = {p["ref"]: p for p in local["processes"]}
    lines = [
        "# One connection, two observers",
        "",
        f"Evidence available by {cloud['cutoff'][:16].replace('T', ' ')} UTC.",
        "",
        "## Endpoint lead",
        "",
        f"Zeek observed {local['observed_connections']} connections. Sysmon recorded {local['endpoint_connections']} network events. "
        f"The sources corroborate {local['corroborated_flows']} flow(s).",
        "",
    ]
    for lead in local["links"]:
        if lead["status"] != "corroborated":
            lines.append(f"- {lead['observation']} remains unresolved ({lead['reason']}).")
            continue
        process = processes[lead["process"]]
        parent = processes.get(process["parent"])
        device = lead["binding"]
        packet = lead["tuple"]
        lines.extend(
            [
                f"- Inventory lists {device['owner'] or 'no unique owner'} for {lead['endpoint']}. "
                f"Device evidence includes {', '.join(device['refs'])}.",
                f"- {parent['image'] if parent else 'Unknown parent'} started {process['image']} ({process['ref']}). "
                f"File events for the process include {', '.join(process['files']) or 'none'}.",
                f"- {lead['observation']} and {lead['flow']} describe the same outbound {packet['protocol'].upper()} flow "
                f"from {packet['src']} port {packet['sport']} to {packet['dst']} port {packet['dport']}.",
                f"- The start times differ by {abs(lead['delta_ms']):g} ms within a {local['skew_limit_ms']} ms limit. "
                f"Internal sensor coverage comes from {', '.join(lead['coverage']['refs'])}.",
                f"- Prior DNS context includes {', '.join(lead['dns_context']) or 'no matching answer'}. "
                "DNS alone cannot identify the originating process.",
            ]
        )
    lines.extend(
        [
            "",
            "## Separate cloud investigation",
            "",
            f"The account at issuance is **{binding['account'] or binding['status']}** ({binding['reason']}). "
            f"The S3 evidence covers {s3['distinct_successful_keys']} distinct successful keys, "
            f"{len(s3['denied'])} denials and {len(s3['unknown'])} unknown outcomes.",
        ]
    )
    for s in cloud["sessions"]:
        b = s["binding"]
        refs = [s["issuance"], *b["mappings"], *b["audits"]]
        lines.append("Cloud session evidence includes " + ", ".join(refs) + ".")
    if report["relationship"]["shared_signin_address"]:
        lines.append(
            "The listed egress address also appears on Entra sign-ins. Multiple clients can share it."
        )
    lines.extend(
        [
            "",
            "No device-bound request links this flow to the cloud credential. The operator, exact sign-in, "
            "endpoint behind the S3 requests and completed delivery remain unknown.",
            "Check a trusted device-side request receipt against the cloud request ID before linking the investigations.",
        ]
    )
    return "\n".join(lines) + "\n"
