"""odin search - custom filter search."""

import click

from odin.common import common_options, emit
from odin.core.connection import connect, get_base_dn
from odin.core.search import paged_search
from odin.suggest import suggest


@click.command(name="search")
@click.option("-f", "--filter", "ldap_filter", required=True, help="Raw LDAP search filter.")
@click.option(
    "-a",
    "--attrs",
    "attrs",
    default="",
    help="Comma-separated list of attributes to return (default: a common set).",
)
@common_options
def search_cmd(host, user, password, output_format, save, gc, ntlm_hash, ldap_filter, attrs):
    """Run a custom LDAP filter search against the directory."""
    base_dn = get_base_dn(host, gc=gc)
    conn = connect(host, user, password, gc=gc, ntlm_hash=ntlm_hash)

    attributes = [a.strip() for a in attrs.split(",") if a.strip()] or None
    entries = paged_search(conn, base_dn, ldap_filter, attributes=attributes)
    conn.unbind()

    count = emit(entries, output_format, save, title="Custom Search Results")
    suggest("search", count)
