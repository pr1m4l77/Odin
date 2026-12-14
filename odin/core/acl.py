"""Security Descriptor / DACL parsing for DCSync rights checking.

Parses the raw (self-relative) NT Security Descriptor binary format
returned by Active Directory for the nTSecurityDescriptor attribute,
looking specifically for ACEs that grant the two DS-Replication
extended (control-access) rights used for DCSync:

    DS-Replication-Get-Changes      1131f6aa-9c07-11d1-f79f-00c04fc2dcd2
    DS-Replication-Get-Changes-All  1131f6ad-9c07-11d1-f79f-00c04fc2dcd2

Only ALLOW aces are considered (DENY aces are ignored - this is a
reconnaissance helper, not a full effective-permissions calculator).
"""

import struct

from ldap3 import SUBTREE
from ldap3.protocol.formatters.formatters import format_sid
from ldap3.utils.conv import escape_bytes

ADS_RIGHT_DS_CONTROL_ACCESS = 0x00000100
GENERIC_ALL = 0x10000000

ACE_TYPE_ACCESS_ALLOWED = 0x00
ACE_TYPE_ACCESS_DENIED = 0x01
ACE_TYPE_ACCESS_ALLOWED_OBJECT = 0x05
ACE_TYPE_ACCESS_DENIED_OBJECT = 0x06

ACE_OBJECT_TYPE_PRESENT = 0x1
ACE_INHERITED_OBJECT_TYPE_PRESENT = 0x2

DS_REPLICATION_GET_CHANGES = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
DS_REPLICATION_GET_CHANGES_ALL = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"

DCSYNC_RIGHT_GUIDS = {DS_REPLICATION_GET_CHANGES, DS_REPLICATION_GET_CHANGES_ALL}

RIGHT_NAMES = {
    DS_REPLICATION_GET_CHANGES: "DS-Replication-Get-Changes",
    DS_REPLICATION_GET_CHANGES_ALL: "DS-Replication-Get-Changes-All",
}

WELL_KNOWN_SIDS = {
    "S-1-1-0": "Everyone",
    "S-1-5-9": "Enterprise Domain Controllers",
    "S-1-5-10": "SELF",
    "S-1-5-11": "Authenticated Users",
    "S-1-5-18": "NT AUTHORITY\\SYSTEM",
    "S-1-5-32-544": "BUILTIN\\Administrators",
    "S-1-5-32-548": "BUILTIN\\Account Operators",
    "S-1-5-32-549": "BUILTIN\\Server Operators",
    "S-1-5-32-550": "BUILTIN\\Print Operators",
    "S-1-5-32-551": "BUILTIN\\Backup Operators",
}


def _guid_bytes_to_str(raw: bytes) -> str:
    """Convert a 16-byte little-endian-mixed GUID blob to its string form."""
    data1 = struct.unpack("<I", raw[0:4])[0]
    data2 = struct.unpack("<H", raw[4:6])[0]
    data3 = struct.unpack("<H", raw[6:8])[0]
    data4 = raw[8:16]
    return "%08x-%04x-%04x-%02x%02x-%s" % (
        data1,
        data2,
        data3,
        data4[0],
        data4[1],
        data4[2:].hex(),
    )


def _parse_ace(ace_type: int, body: bytes):
    """Return (rights:set, sid_bytes) if this ACE grants a DCSync right, else None."""
    if len(body) < 4:
        return None
    mask = struct.unpack("<I", body[0:4])[0]

    if ace_type in (ACE_TYPE_ACCESS_ALLOWED, ACE_TYPE_ACCESS_DENIED):
        if ace_type == ACE_TYPE_ACCESS_DENIED:
            return None
        sid_bytes = body[4:]
        if not sid_bytes:
            return None
        if mask & GENERIC_ALL or mask & ADS_RIGHT_DS_CONTROL_ACCESS:
            # No object-type restriction: grants every control-access right,
            # which includes both DCSync rights.
            return set(DCSYNC_RIGHT_GUIDS), sid_bytes
        return None

    if ace_type in (ACE_TYPE_ACCESS_ALLOWED_OBJECT, ACE_TYPE_ACCESS_DENIED_OBJECT):
        if ace_type == ACE_TYPE_ACCESS_DENIED_OBJECT:
            return None
        if len(body) < 8:
            return None
        flags = struct.unpack("<I", body[4:8])[0]
        pos = 8
        object_type = None
        if flags & ACE_OBJECT_TYPE_PRESENT:
            if len(body) < pos + 16:
                return None
            object_type = _guid_bytes_to_str(body[pos:pos + 16])
            pos += 16
        if flags & ACE_INHERITED_OBJECT_TYPE_PRESENT:
            pos += 16
        sid_bytes = body[pos:]
        if not sid_bytes:
            return None

        if not (mask & ADS_RIGHT_DS_CONTROL_ACCESS):
            return None

        if object_type is None:
            return set(DCSYNC_RIGHT_GUIDS), sid_bytes
        if object_type.lower() in DCSYNC_RIGHT_GUIDS:
            return {object_type.lower()}, sid_bytes
        return None

    return None


def parse_dacl_for_dcsync(sd_bytes: bytes):
    """Parse a self-relative security descriptor's DACL for DCSync-relevant ACEs.

    Returns a dict: sid_bytes -> set of right GUID strings granted.
    """
    grants = {}
    if not sd_bytes or len(sd_bytes) < 20:
        return grants

    offset_dacl = struct.unpack("<I", sd_bytes[16:20])[0]
    if offset_dacl == 0 or offset_dacl + 8 > len(sd_bytes):
        return grants

    acl = sd_bytes[offset_dacl:]
    ace_count = struct.unpack("<H", acl[4:6])[0]

    pos = 8
    for _ in range(ace_count):
        if pos + 4 > len(acl):
            break
        ace_type = acl[pos]
        ace_size = struct.unpack("<H", acl[pos + 2:pos + 4])[0]
        if ace_size < 4 or pos + ace_size > len(acl):
            break
        body = acl[pos + 4:pos + ace_size]

        result = _parse_ace(ace_type, body)
        if result:
            rights, sid_bytes = result
            grants.setdefault(sid_bytes, set()).update(rights)

        pos += ace_size

    return grants


def sid_to_string(sid_bytes: bytes) -> str:
    return format_sid(sid_bytes)


def resolve_principal(conn, base_dn: str, sid_bytes: bytes) -> str:
    """Resolve a raw SID to a human-readable principal name, best-effort."""
    sid_str = sid_to_string(sid_bytes)

    if sid_str in WELL_KNOWN_SIDS:
        return f"{WELL_KNOWN_SIDS[sid_str]} ({sid_str})"

    try:
        conn.search(
            search_base=base_dn,
            search_filter=f"(objectSid={escape_bytes(sid_bytes)})",
            search_scope=SUBTREE,
            attributes=["sAMAccountName"],
        )
        if conn.entries:
            entry = conn.entries[0]
            try:
                name = str(entry["sAMAccountName"])
            except Exception:
                name = str(entry.entry_dn)
            return f"{name} ({sid_str})"
    except Exception:
        pass

    return sid_str
