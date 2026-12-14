"""odin probe - anonymous Root DSE query, auto-discover base DN/hostname/auth."""

import click
from rich.console import Console
from rich.table import Table

from odin.banner import show_banner
from odin.core.connection import probe_root_dse
from odin.suggest import suggest

console = Console()


@click.command(name="probe")
@click.option("-H", "--host", required=True, help="Target DC IP or hostname.")
@click.option("--gc", is_flag=True, default=False, help="Use Global Catalog mode (port 3268).")
def probe_cmd(host, gc):
    """Anonymous Root DSE query: auto-discover base DN, hostname, auth methods."""
    show_banner()
    console.print(f"[bold]Probing[/bold] {host} (anonymous bind)...\n")

    info = probe_root_dse(host, gc=gc)

    table = Table(title="Root DSE", header_style="bold white", show_lines=False)
    table.add_column("Attribute")
    table.add_column("Value", overflow="fold")

    table.add_row("Host", str(info.get("host")))
    table.add_row("DNS Hostname", str(info.get("dns_host_name")))
    table.add_row("Default Naming Context", str(info.get("default_naming_context")))
    table.add_row("Domain Functionality", str(info.get("domain_functionality")))
    table.add_row("Forest Functionality", str(info.get("forest_functionality")))
    table.add_row("Supported LDAP Versions", ", ".join(info.get("supported_ldap_version") or []))
    table.add_row("SASL Mechanisms", ", ".join(info.get("supported_sasl_mechanisms") or []))
    naming_contexts = info.get("naming_contexts") or []
    table.add_row("Naming Contexts", "\n".join(naming_contexts))

    console.print(table)
    suggest("probe")
