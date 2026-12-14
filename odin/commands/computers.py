"""odin computers - enumerate computer accounts."""

import click

from odin.common import common_options, emit
from odin.core.connection import connect, get_base_dn
from odin.core.search import paged_search
from odin.suggest import suggest

FILTER = "(objectCategory=computer)"
ATTRS = ["sAMAccountName", "distinguishedName", "operatingSystem", "dNSHostName", "userAccountControl"]


@click.command(name="computers")
@common_options
def computers_cmd(host, user, password, output_format, save, gc, ntlm_hash):
    """Enumerate computer accounts."""
    base_dn = get_base_dn(host, gc=gc)
    conn = connect(host, user, password, gc=gc, ntlm_hash=ntlm_hash)
    entries = paged_search(conn, base_dn, FILTER, attributes=ATTRS)
    conn.unbind()

    count = emit(entries, output_format, save, title="Computer Accounts")
    suggest("computers", count)
