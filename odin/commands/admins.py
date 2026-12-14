"""odin admins - find adminCount=1 accounts (privileged accounts)."""

import click

from odin.common import common_options, emit
from odin.core.connection import connect, get_base_dn
from odin.core.search import paged_search
from odin.suggest import suggest

FILTER = "(adminCount=1)"
ATTRS = ["sAMAccountName", "distinguishedName", "objectCategory", "userAccountControl", "memberOf"]


@click.command(name="admins")
@common_options
def admins_cmd(host, user, password, output_format, save, gc, ntlm_hash):
    """Find adminCount=1 accounts (privileged / protected objects)."""
    base_dn = get_base_dn(host, gc=gc)
    conn = connect(host, user, password, gc=gc, ntlm_hash=ntlm_hash)
    entries = paged_search(conn, base_dn, FILTER, attributes=ATTRS)
    conn.unbind()

    count = emit(entries, output_format, save, title="Privileged Accounts (adminCount=1)")
    suggest("admins", count)
