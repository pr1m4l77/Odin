"""odin asrep - find AS-REP roastable accounts (UAC bit 4194304)."""

import click

from odin.common import common_options, emit
from odin.core.connection import connect, get_base_dn
from odin.core.search import paged_search
from odin.suggest import suggest

FILTER = (
    "(&(objectCategory=person)(objectClass=user)"
    "(userAccountControl:1.2.840.113556.1.4.803:=4194304))"
)
ATTRS = ["sAMAccountName", "distinguishedName", "userAccountControl", "memberOf"]


@click.command(name="asrep")
@common_options
def asrep_cmd(host, user, password, output_format, save, gc, ntlm_hash):
    """Find AS-REP roastable accounts (DONT_REQ_PREAUTH set)."""
    base_dn = get_base_dn(host, gc=gc)
    conn = connect(host, user, password, gc=gc, ntlm_hash=ntlm_hash)
    entries = paged_search(conn, base_dn, FILTER, attributes=ATTRS)
    conn.unbind()

    count = emit(entries, output_format, save, title="AS-REP Roastable Accounts")
    suggest("asrep", count)
