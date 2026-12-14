"""odin addgroup - add a user to a group.

Note: the spec for this command uses --user for the target user DN,
which collides with the global -u/--user login flag used everywhere
else. Here -u is accepted short-form only for the login username, and
the long --user flag is reserved for the target user's DN.
"""

import click
from rich.console import Console

from odin.banner import show_banner
from odin.common import validate_auth
from odin.core.connection import connect, die
from odin.core.modify import add_to_group

console = Console()


@click.command(name="addgroup")
@click.option("-H", "--host", required=True, help="Target DC IP or hostname.")
@click.option("-u", "login_user", required=True, help="Login username in user@domain format.")
@click.option("-p", "--pass", "password", default=None, help="Password.")
@click.option(
    "--hash",
    "ntlm_hash",
    default=None,
    help="NTLM hash for pass-the-hash auth (LM:NT or bare 32-char NT hash). Mutually exclusive with -p.",
)
@click.option("--user", "user_dn", required=True, help="Distinguished Name of the user to add.")
@click.option("--group", "group_dn", required=True, help="Distinguished Name of the target group.")
@click.option("--gc", is_flag=True, default=False, help="Use Global Catalog mode (port 3268).")
def addgroup_cmd(host, login_user, password, ntlm_hash, user_dn, group_dn, gc):
    """Add a user to a group."""
    show_banner()
    validate_auth(password, ntlm_hash)
    if not password and not ntlm_hash:
        die("Provide -p/--pass or --hash.")
    conn = connect(host, login_user, password, gc=gc, ntlm_hash=ntlm_hash)
    ok = add_to_group(conn, user_dn, group_dn)
    conn.unbind()

    if ok:
        console.print(f"[bold green][+][/bold green] Added {user_dn} to {group_dn}")
    else:
        console.print(f"[bold red][-][/bold red] Failed to add {user_dn} to {group_dn}")
