"""LDIF output rendering."""

from rich.console import Console

console = Console()


def _ldif_value(v):
    if isinstance(v, bytes):
        return v.decode("utf-8", errors="replace")
    return str(v)


def render_ldif(entries) -> str:
    """Print and return entries as raw LDIF text."""
    lines = []
    for e in entries:
        lines.append(f"dn: {e.get('dn', '')}")
        for key, values in e.get("attributes", {}).items():
            if not isinstance(values, list):
                values = [values]
            for v in values:
                lines.append(f"{key}: {_ldif_value(v)}")
        lines.append("")

    ldif_text = "\n".join(lines)
    console.print(ldif_text)
    return ldif_text
