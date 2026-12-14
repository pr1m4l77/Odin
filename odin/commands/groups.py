"""odin groups - enumerate groups."""

import click

from odin.common import common_options, emit
from odin.core.connection import connect, get_base_dn
from odin.core.search import paged_search
from odin.suggest import suggest

FILTER = "(objectCategory=group)"
ATTRS = ["sAMAccountName", "distinguishedName", "member", "description"]


@click.command(name="groups")
@common_options
def groups_cmd(host, user, password, output_format, save, gc, ntlm_hash):
    """Enumerate groups."""
    base_dn = get_base_dn(host, gc=gc)
    conn = connect(host, user, password, gc=gc, ntlm_hash=ntlm_hash)
    entries = paged_search(conn, base_dn, FILTER, attributes=ATTRS)
    conn.unbind()

    count = emit(entries, output_format, save, title="Groups")
    suggest("groups", count)
