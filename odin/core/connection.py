"""LDAP connection handling and Root DSE / base DN discovery."""

import sys

import ssl
from ldap3 import ALL, Server, Connection, NTLM, SIMPLE, Tls
from ldap3.core.exceptions import LDAPException
from rich.console import Console

console = Console()

LDAP_PORT = 389
LDAPS_PORT = 636
GC_PORT = 3268
GC_SSL_PORT = 3269


def die(message: str) -> None:
    console.print(f"[bold red][-][/bold red] {message}")
    sys.exit(1)


def get_server(host: str, use_ssl: bool = False, gc: bool = False) -> Server:
    """Build an ldap3 Server object for the given host/mode."""
    if gc:
        port = GC_SSL_PORT if use_ssl else GC_PORT
    else:
        port = LDAPS_PORT if use_ssl else LDAP_PORT
    tls_config = Tls(validate=ssl.CERT_NONE) if use_ssl else None
    return Server(host, port=port, use_ssl=use_ssl, tls=tls_config, get_info=ALL)


def probe_root_dse(host: str, gc: bool = False):
    """Anonymously bind and pull Root DSE info: base DN, hostname, auth methods."""
    server = get_server(host, use_ssl=False, gc=gc)
    try:
        conn = Connection(server, auto_bind=True)
    except LDAPException as exc:
        die(f"Failed to connect/bind anonymously to {host}: {exc}")

    info = {
        "host": host,
        "default_naming_context": None,
        "dns_host_name": None,
        "supported_sasl_mechanisms": None,
        "supported_ldap_version": None,
        "domain_functionality": None,
        "forest_functionality": None,
        "naming_contexts": None,
    }

    try:
        attrs = server.info.raw if server.info else {}
        info["default_naming_context"] = _first(attrs.get("defaultNamingContext"))
        info["dns_host_name"] = _first(attrs.get("dnsHostName"))
        info["supported_sasl_mechanisms"] = _decode_list(attrs.get("supportedSASLMechanisms"))
        info["supported_ldap_version"] = _decode_list(attrs.get("supportedLDAPVersion"))
        info["domain_functionality"] = _first(attrs.get("domainFunctionality"))
        info["forest_functionality"] = _first(attrs.get("forestFunctionality"))
        info["naming_contexts"] = _decode_list(attrs.get("namingContexts"))
    except Exception:
        pass

    conn.unbind()
    return info


def _first(value):
    if not value:
        return None
    if isinstance(value, list):
        value = value[0]
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def _decode_list(values):
    if not values:
        return []
    out = []
    for v in values:
        if isinstance(v, bytes):
            out.append(v.decode("utf-8", errors="replace"))
        else:
            out.append(v)
    return out


def discover_base_dn(host: str, gc: bool = False) -> str:
    """Discover the defaultNamingContext via an anonymous Root DSE query."""
    if gc:
        return ""
    info = probe_root_dse(host, gc=gc)
    base_dn = info.get("default_naming_context")
    if not base_dn:
        die(
            "Could not auto-discover base DN from Root DSE "
            "(defaultNamingContext missing). Anonymous bind may be disabled."
        )
    return base_dn


LM_NULL_HASH = "aad3b435b51404eeaad3b435b51404ee"


def _normalize_ntlm_password(ntlm_hash: str) -> str:
    """Normalize a user-supplied hash into ldap3's NTLM 'LM:NT' password format.

    Accepts either a full "LM:NT" pair (used as-is) or a bare 32-hex-char NT
    hash, which gets the well-known empty-LM-hash prefix prepended.
    """
    ntlm_hash = (ntlm_hash or "").strip()
    if ":" in ntlm_hash:
        lm, _, nt = ntlm_hash.partition(":")
        if not lm or not nt:
            die(f"Malformed --hash value '{ntlm_hash}'. Expected LM:NT or a bare 32-char NT hash.")
        return f"{lm}:{nt}"
    if len(ntlm_hash) != 32:
        die(f"Malformed --hash value '{ntlm_hash}'. Expected LM:NT or a bare 32-char NT hash.")
    return f"{LM_NULL_HASH}:{ntlm_hash}"


def _derive_netbios_domain(host: str):
    """Best-effort anonymous discovery of the NetBIOS-style domain name."""
    try:
        info = probe_root_dse(host, gc=False)
    except SystemExit:
        return None
    base_dn = info.get("default_naming_context") or ""
    first_rdn = base_dn.split(",")[0] if base_dn else ""
    if first_rdn.upper().startswith("DC="):
        return first_rdn[3:].upper()
    return None


def _build_ntlm_user(user: str, host: str) -> str:
    """Build a 'DOMAIN\\username' string for NTLM auth.

    Accepts an existing 'DOMAIN\\user' or 'user@domain' form as-is (converted
    to DOMAIN\\user); for a bare username, auto-discovers the domain via an
    anonymous Root DSE probe.
    """
    if not user:
        die("--hash requires -u/--user (e.g. Administrator, user@domain, or DOMAIN\\\\user).")
    if "\\" in user:
        return user
    if "@" in user:
        uname, domain = user.split("@", 1)
        netbios = domain.split(".")[0].upper()
        return f"{netbios}\\{uname}"
    netbios = _derive_netbios_domain(host)
    if not netbios:
        die(
            "Could not auto-discover the domain for NTLM auth. "
            "Specify -u as 'DOMAIN\\\\username' or 'user@domain' instead."
        )
    return f"{netbios}\\{user}"


def connect(
    host: str,
    user: str,
    password: str,
    use_ssl: bool = False,
    gc: bool = False,
    ntlm_hash: str = None,
) -> Connection:
    """Authenticate to the DC and return a bound Connection.

    - If ntlm_hash is given, authenticates via pass-the-hash (NTLM).
    - Else if user/password are both missing/empty, falls back to an
      anonymous bind, exactly like probe does. This supports misconfigured
      AD environments that allow anonymous LDAP enumeration.
    - Else authenticates via a SIMPLE bind with user/password.
    """
    server = get_server(host, use_ssl=use_ssl, gc=gc)

    if ntlm_hash:
        ntlm_user = _build_ntlm_user(user, host)
        ntlm_password = _normalize_ntlm_password(ntlm_hash)
        try:
            conn = Connection(
                server,
                user=ntlm_user,
                password=ntlm_password,
                authentication=NTLM,
                auto_bind=True,
            )
        except LDAPException as exc:
            die(f"NTLM bind (pass-the-hash) failed for {ntlm_user}@{host}: {exc}")
        return conn

    if not user and not password:
        try:
            conn = Connection(server, auto_bind=True)
        except LDAPException as exc:
            die(f"Failed to connect/bind anonymously to {host}: {exc}")
        return conn

    try:
        conn = Connection(
            server,
            user=user,
            password=password,
            authentication=SIMPLE,
            auto_bind=True,
        )
    except LDAPException as exc:
        die(f"Bind failed for {user}@{host}: {exc}")
    return conn


def get_base_dn(host: str, gc: bool = False) -> str:
    """Convenience wrapper: discover base DN (empty string in GC mode)."""
    if gc:
        return ""
    return discover_base_dn(host, gc=gc)
