"""odin dcsync-check - find principals holding DCSync rights on the domain."""

import json as json_lib

import click
from ldap3 import BASE
from ldap3.protocol.microsoft import security_descriptor_control
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from odin.common import common_options
from odin.core.acl import RIGHT_NAMES, parse_dacl_for_dcsync, resolve_principal
from odin.core.connection import connect, get_base_dn

console = Console()

# DACL_SECURITY_INFORMATION only - we just need the DACL, not owner/group/SACL.
DACL_SECURITY_INFORMATION = 0x04


@click.command(name="dcsync-check")
@common_options
def dcsync_check_cmd(host, user, password, output_format, save, gc, ntlm_hash):
    """Check which principals hold DCSync rights on the domain root object.

    Reads the nTSecurityDescriptor of the domain root (base DN), parses its
    DACL, and reports any principal granted DS-Replication-Get-Changes
    and/or DS-Replication-Get-Changes-All.
    """
    base_dn = get_base_dn(host, gc=gc)
    conn = connect(host, user, password, gc=gc, ntlm_hash=ntlm_hash)

    conn.search(
        search_base=base_dn,
        search_filter="(objectClass=*)",
        search_scope=BASE,
        attributes=["nTSecurityDescriptor"],
        controls=security_descriptor_control(sdflags=DACL_SECURITY_INFORMATION),
    )

    if not conn.response:
        console.print("[yellow][!] Could not read the domain root object.[/yellow]")
        conn.unbind()
        return

    raw_attrs = conn.response[0].get("raw_attributes", {})
    raw_sd = raw_attrs.get("nTSecurityDescriptor")
    if not raw_sd:
        console.print(
            "[yellow][!] nTSecurityDescriptor was not returned "
            "(insufficient rights to read it, or it is empty).[/yellow]"
        )
        conn.unbind()
        return

    grants = parse_dacl_for_dcsync(raw_sd[0])

    rows = []
    full_count = 0
    for sid_bytes, rights in grants.items():
        principal = resolve_principal(conn, base_dn, sid_bytes)
        right_names = sorted(RIGHT_NAMES[r] for r in rights)
        if len(rights) >= 2:
            status = "Full DCSync capable"
            full_count += 1
        else:
            status = "Partial"
        rows.append({"principal": principal, "rights": ", ".join(right_names), "status": status})

    conn.unbind()

    # Full-capable accounts first.
    rows.sort(key=lambda r: r["status"] != "Full DCSync capable")

    if output_format == "json":
        payload = json_lib.dumps(rows, indent=2)
        console.print(payload)
        if save:
            with open(save, "w") as f:
                f.write(payload)
            console.print(f"[dim]Saved JSON output to {save}[/dim]")
    elif output_format == "ldif":
        lines = []
        for r in rows:
            lines.append(f"principal: {r['principal']}")
            lines.append(f"rights: {r['rights']}")
            lines.append(f"status: {r['status']}")
            lines.append("")
        text = "\n".join(lines)
        console.print(text)
        if save:
            with open(save, "w") as f:
                f.write(text)
            console.print(f"[dim]Saved LDIF-style output to {save}[/dim]")
    else:
        if not rows:
            console.print("[yellow][!] No principals found with DCSync rights.[/yellow]")
        else:
            table = Table(title="DCSync Rights", header_style="bold white", show_lines=False)
            table.add_column("Principal", overflow="fold")
            table.add_column("Rights", overflow="fold")
            table.add_column("Status")
            for r in rows:
                style = "bold green" if r["status"] == "Full DCSync capable" else "yellow"
                table.add_row(r["principal"], r["rights"], f"[{style}]{r['status']}[/{style}]")
            console.print(table)
            console.print(f"\n[bold]{len(rows)}[/bold] principal(s) with DCSync-related rights.")

        if save:
            with open(save, "w") as f:
                for r in rows:
                    f.write(f"{r['principal']} | {r['rights']} | {r['status']}\n")
            console.print(f"[dim]Saved table output to {save}[/dim]")

    if full_count:
        console.print(
            Panel(
                "Accounts with Full DCSync -> try: "
                "impacket-secretsdump <domain>/<user>@<dc>",
                title="Next steps",
                border_style="dim",
                expand=False,
            )
        )
