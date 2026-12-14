"""odin users - enumerate human user accounts."""

import click

from odin.common import common_options, emit
from odin.core.connection import connect, get_base_dn
from odin.core.search import paged_search
from odin.suggest import suggest

FILTER = "(&(objectCategory=person)(objectClass=user))"
ATTRS = ["sAMAccountName", "distinguishedName", "userAccountControl", "memberOf", "description"]


@click.command(name="users")
@common_options
def users_cmd(host, user, password, output_format, save, gc, ntlm_hash):
    """Enumerate human user accounts."""
    base_dn = get_base_dn(host, gc=gc)
    conn = connect(host, user, password, gc=gc, ntlm_hash=ntlm_hash)
    entries = paged_search(conn, base_dn, FILTER, attributes=ATTRS)
    conn.unbind()

    count = emit(entries, output_format, save, title="Human User Accounts")
    suggest("users", count)
