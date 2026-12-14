"""LDAP filter escaping helpers.

Always escape user-controlled input before composing an LDAP filter string
to prevent LDAP injection. This wraps ldap3's escape_filter_chars so every
command module gets consistent behavior from one place.
"""

from ldap3.utils.conv import escape_filter_chars


def esc(value: str) -> str:
    """Escape a value for safe inclusion in an LDAP search filter."""
    if value is None:
        return value
    return escape_filter_chars(str(value))
