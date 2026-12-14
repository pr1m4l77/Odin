"""odin enable - enable a disabled account."""

import click
from rich.console import Console

from odin.banner import show_banner
from odin.common import validate_auth
from odin.core.connection import connect, die
from odin.core.modify import set_account_enabled

console = Console()


@click.command(name="enable")
@click.option("-H", "--host", required=True, help="Target DC IP or hostname.")
@click.option("-u", "--user", required=True, help="Username in user@domain format.")
@click.option("-p", "--pass", "password", default=None, help="Password.")
@click.option(
    "--hash",
    "ntlm_hash",
    default=None,
    help="NTLM hash for pass-the-hash auth (LM:NT or bare 32-char NT hash). Mutually exclusive with -p.",
)
@click.option("--target", required=True, help="Distinguished Name of the account to enable.")
@click.option("--gc", is_flag=True, default=False, help="Use Global Catalog mode (port 3268).")
def enable_cmd(host, user, password, ntlm_hash, target, gc):
    """Enable a disabled account by clearing the ACCOUNTDISABLE bit."""
    show_banner()
    validate_auth(password, ntlm_hash)
    if not password and not ntlm_hash:
        die("Provide -p/--pass or --hash.")
    conn = connect(host, user, password, gc=gc, ntlm_hash=ntlm_hash)
    ok = set_account_enabled(conn, target, enabled=True)
    conn.unbind()

    if ok:
        console.print(f"[bold green][+][/bold green] Enabled account: {target}")
    else:
        console.print(f"[bold red][-][/bold red] Failed to enable account: {target}")
