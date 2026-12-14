"""odin disabled - find disabled accounts (UAC bit 2)."""

import click

from odin.common import common_options, emit
from odin.core.connection import connect, get_base_dn
from odin.core.search import paged_search
from odin.suggest import suggest

FILTER = (
    "(&(objectCategory=person)(objectClass=user)"
    "(userAccountControl:1.2.840.113556.1.4.803:=2))"
)
ATTRS = ["sAMAccountName", "distinguishedName", "userAccountControl", "memberOf", "description"]


@click.command(name="disabled")
@common_options
def disabled_cmd(host, user, password, output_format, save, gc, ntlm_hash):
    """Find disabled accounts (ACCOUNTDISABLE set)."""
    base_dn = get_base_dn(host, gc=gc)
    conn = connect(host, user, password, gc=gc, ntlm_hash=ntlm_hash)
    entries = paged_search(conn, base_dn, FILTER, attributes=ATTRS)
    conn.unbind()

    count = emit(entries, output_format, save, title="Disabled Accounts")
    suggest("disabled", count)
