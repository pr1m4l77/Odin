"""Paged LDAP search helpers.

All enumeration commands use paged search (PagedResultsControl, page
size 1000) so large domains do not get silently truncated at the LDAP
server's default result size limit (typically 1000 entries on AD).
"""

from ldap3 import SUBTREE

PAGE_SIZE = 1000

DEFAULT_ATTRS = [
    "sAMAccountName",
    "distinguishedName",
    "userAccountControl",
    "memberOf",
    "description",
]


def paged_search(conn, base_dn, search_filter, attributes=None, page_size=PAGE_SIZE):
    """Run a paged search and return a list of entry dicts.

    Each returned dict has 'dn' and 'attributes' keys, mirroring the
    shape callers need for table/json/ldif rendering. Uses ldap3's
    built-in paged search generator so no result set is cut off at
    1000 entries regardless of domain size.
    """
    if attributes is None:
        attributes = DEFAULT_ATTRS

    entries = []
    results = conn.extend.standard.paged_search(
        search_base=base_dn,
        search_filter=search_filter,
        search_scope=SUBTREE,
        attributes=attributes,
        paged_size=page_size,
        generator=True,
    )

    for entry in results:
        if entry.get("type") != "searchResEntry":
            continue
        entries.append(
            {
                "dn": entry.get("dn"),
                "attributes": entry.get("attributes", {}),
            }
        )

    return entries
