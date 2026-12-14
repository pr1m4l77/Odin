"""Smart 'Next steps' suggestions printed after every command."""

from rich.console import Console
from rich.panel import Panel

console = Console()

_SUGGESTIONS = {
    "kerb": "Found {n} Kerberoastable accounts -> try: impacket-GetUserSPNs or hashcat -m 13100",
    "asrep": "Found {n} AS-REP roastable accounts -> try: impacket-GetNPUsers or hashcat -m 18200",
    "admins": "Found {n} privileged accounts -> try: odin kerb, odin asrep on these targets",
    "users": "Found {n} users -> try: odin kerb, odin asrep, odin disabled",
    "probe": "Base DN discovered -> try: odin users, odin kerb, odin asrep",
    "disabled": "Found {n} disabled accounts -> investigate for stale privileged accounts",
    "computers": "Found {n} computer accounts -> try: odin kerb (unconstrained delegation hunting next)",
    "groups": "Found {n} groups -> try: odin admins to cross-reference adminCount=1 members",
}


def suggest(command: str, count: int = 0) -> None:
    """Print a 'Next steps' panel for the given command context."""
    template = _SUGGESTIONS.get(command)
    if not template:
        return
    text = template.format(n=count)
    console.print(Panel(text, title="Next steps", border_style="dim", expand=False))
