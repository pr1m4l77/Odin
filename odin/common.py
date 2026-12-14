"""Shared CLI options and output dispatch used by every command module."""

import functools
import json as json_lib

import click
from rich.console import Console

from odin.banner import show_banner
from odin.core.connection import die
from odin.output.table import render_table
from odin.output.json_out import render_json, _json_safe
from odin.output.ldif_out import render_ldif

console = Console()


def validate_auth(password, ntlm_hash):
    """-p/--pass and --hash are mutually exclusive; bail out if both are set."""
    if password and ntlm_hash:
        die("-p/--pass and --hash are mutually exclusive. Use one or the other.")


def common_options(func):
    """Decorator adding the global flags shared by every command."""

    @click.option("-H", "--host", required=True, help="Target DC IP or hostname.")
    @click.option("-u", "--user", default=None, help="Username in user@domain format.")
    @click.option("-p", "--pass", "password", default=None, help="Password.")
    @click.option(
        "--hash",
        "ntlm_hash",
        default=None,
        help="NTLM hash for pass-the-hash auth (LM:NT or bare 32-char NT hash). Mutually exclusive with -p.",
    )
    @click.option(
        "-o",
        "--output",
        "output_format",
        type=click.Choice(["table", "json", "ldif"]),
        default="table",
        help="Output format.",
    )
    @click.option("--save", default=None, help="Save output to this file.")
    @click.option("--gc", is_flag=True, default=False, help="Use Global Catalog mode (port 3268).")
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        show_banner()
        validate_auth(kwargs.get("password"), kwargs.get("ntlm_hash"))
        return func(*args, **kwargs)

    return wrapper


def emit(entries, output_format: str, save: str, title: str = "Results"):
    """Render entries in the requested format and optionally save to file."""
    if output_format == "json":
        safe = render_json(entries)
        if save:
            with open(save, "w") as f:
                json_lib.dump(safe, f, indent=2, default=str)
            console.print(f"[dim]Saved JSON output to {save}[/dim]")
    elif output_format == "ldif":
        ldif_text = render_ldif(entries)
        if save:
            with open(save, "w") as f:
                f.write(ldif_text)
            console.print(f"[dim]Saved LDIF output to {save}[/dim]")
    else:
        render_table(entries, title=title)
        if save:
            lines = []
            for e in entries:
                lines.append(f"DN: {e.get('dn', '')}")
                for k, v in e.get("attributes", {}).items():
                    lines.append(f"  {k}: {_json_safe(v)}")
                lines.append("")
            with open(save, "w") as f:
                f.write("\n".join(lines))
            console.print(f"[dim]Saved table output to {save}[/dim]")

    return len(entries)
