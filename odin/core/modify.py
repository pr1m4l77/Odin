"""Write operations: enable/disable accounts, set passwords, group membership."""

import sys

from ldap3 import MODIFY_REPLACE, MODIFY_ADD
from ldap3.extend.microsoft.modifyPassword import ad_modify_password
from rich.console import Console

console = Console()

UAC_ACCOUNTDISABLE = 2


def die(message: str) -> None:
    console.print(f"[bold red][-][/bold red] {message}")
    sys.exit(1)


def _get_uac(conn, target_dn: str) -> int:
    conn.search(
        search_base=target_dn,
        search_filter="(objectClass=*)",
        search_scope="BASE",
        attributes=["userAccountControl"],
    )
    if not conn.entries:
        die(f"Target DN not found: {target_dn}")
    uac = conn.entries[0]["userAccountControl"].value
    return int(uac)


def set_account_enabled(conn, target_dn: str, enabled: bool) -> bool:
    """Enable or disable an account by clearing/setting the ACCOUNTDISABLE bit."""
    current_uac = _get_uac(conn, target_dn)
    if enabled:
        new_uac = current_uac & ~UAC_ACCOUNTDISABLE
    else:
        new_uac = current_uac | UAC_ACCOUNTDISABLE

    ok = conn.modify(target_dn, {"userAccountControl": [(MODIFY_REPLACE, [new_uac])]})
    if not ok:
        console.print(f"[bold red][-][/bold red] Modify failed: {conn.result}")
    return ok


def set_password(conn, target_dn: str, new_password: str) -> bool:
    """Set a user's password. Requires the connection to be over LDAPS.

    Caller is responsible for verifying the connection is SSL/TLS before
    calling this; set_password does not itself open a new connection.
    """
    if not conn.server.ssl:
        die("setpwd requires LDAPS (port 636). Refusing to send password over plaintext LDAP.")

    ok = ad_modify_password(conn, target_dn, new_password, old_password=None)
    if not ok:
        console.print(f"[bold red][-][/bold red] Password change failed: {conn.result}")
    return ok


def add_to_group(conn, user_dn: str, group_dn: str) -> bool:
    """Add a user DN to a group's member attribute."""
    ok = conn.modify(group_dn, {"member": [(MODIFY_ADD, [user_dn])]})
    if not ok:
        console.print(f"[bold red][-][/bold red] Modify failed: {conn.result}")
    return ok
