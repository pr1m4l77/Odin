# Odin

```
  ____  _____ _____ _   _
 / __ \|  __ \_   _| \ | |
| |  | | |  | || | |  \| |
| |  | | |  | || | | . ` |
| |__| | |__| || |_| |\  |
 \____/|_____/_____|_| \_|
```

**Odin sacrificed an eye for knowledge. You won't have to.**
*by pr1m4l*

An Active Directory LDAP enumeration and manipulation tool.

## Installation

```bash
git clone https://github.com/pr1m4l77/Odin.git
cd Odin
pip install -e .
```

This registers `odin` as a system command via setuptools entry points.

## Usage

```
odin --help
```

### Global flags (every command)

| Flag | Description |
|---|---|
| `-H, --host`   | Target DC IP or hostname |
| `-u, --user`   | Username in `user@domain` format |
| `-p, --pass`   | Password |
| `-o, --output` | Output format: `table` (default), `json`, `ldif` |
| `--save`       | Save output to file |
| `--gc`         | Global Catalog mode (port 3268, forest-wide search) |

### Commands

```
odin probe     -H <ip>                                             # anonymous Root DSE query
odin search    -H <ip> -u <user> -p <pass> -f <filter> -a <attrs>   # custom filter search
odin users     -H <ip> -u <user> -p <pass>                         # human user accounts
odin computers -H <ip> -u <user> -p <pass>                         # computer accounts
odin groups    -H <ip> -u <user> -p <pass>                         # groups
odin admins    -H <ip> -u <user> -p <pass>                         # adminCount=1 accounts
odin kerb      -H <ip> -u <user> -p <pass>                         # Kerberoastable accounts
odin asrep     -H <ip> -u <user> -p <pass>                         # AS-REP roastable accounts
odin disabled  -H <ip> -u <user> -p <pass>                         # disabled accounts
odin enable    -H <ip> -u <user> -p <pass> --target <dn>           # enable an account
odin disable   -H <ip> -u <user> -p <pass> --target <dn>           # disable an account
odin setpwd    -H <ip> -u <user> -p <pass> --target <dn> --newpwd <pwd>   # set password (LDAPS only)
odin addgroup  -H <ip> -u <user> -p <pass> --user <dn> --group <dn>       # add user to group
```

## Implementation notes

- **Base DN** is always auto-discovered from the Root DSE `defaultNamingContext`
  via an anonymous bind — never hardcoded.
- **LDAP injection** is prevented by escaping all user-supplied input with
  ldap3's `escape_filter_chars()` before it is inserted into a filter.
- **`setpwd`** refuses to run over plaintext LDAP and requires LDAPS (port 636).
- **Enumeration commands** use paged search (page size 1000) so large domains
  are not cut off at the LDAP server's default 1000-entry result limit.
- **`--gc`** switches to port 3268 and searches the empty-string base DN
  (forest-wide, Global Catalog).
- After every command, Odin prints a **"Next steps"** suggestion panel
  pointing at useful follow-up commands or external tools
  (`impacket-GetUserSPNs`, `hashcat`, etc).

## Disclaimer

For use only against systems you are authorized to test.

