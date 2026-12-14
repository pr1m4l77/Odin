"""odin kerb - find Kerberoastable accounts (servicePrincipalName=*)."""

import click

from odin.common import common_options, emit
from odin.core.connection import connect, get_base_dn
from odin.core.search import paged_search
from odin.suggest import suggest

FILTER = "(&(objectCategory=person)(objectClass=user)(servicePrincipalName=*))"
ATTRS = ["sAMAccountName", "distinguishedName", "servicePrincipalName", "userAccountControl", "memberOf"]


@click.command(name="kerb")
@common_options
def kerb_cmd(host, user, password, output_format, save, gc, ntlm_hash):
    """Find Kerberoastable accounts (servicePrincipalName set)."""
    base_dn = get_base_dn(host, gc=gc)
    conn = connect(host, user, password, gc=gc, ntlm_hash=ntlm_hash)
    entries = paged_search(conn, base_dn, FILTER, attributes=ATTRS)
    conn.unbind()

    count = emit(entries, output_format, save, title="Kerberoastable Accounts")
    suggest("kerb", count)
