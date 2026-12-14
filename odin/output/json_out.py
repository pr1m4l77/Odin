"""JSON output rendering."""

import json

from rich.console import Console

console = Console()


def _json_safe(value):
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, list):
        return [_json_safe(v) for v in value]
    if isinstance(value, dict):
        return {k: _json_safe(v) for k, v in value.items()}
    return value


def render_json(entries):
    """Print entries as proper JSON."""
    safe = []
    for e in entries:
        safe.append(
            {
                "dn": e.get("dn"),
                "attributes": _json_safe(e.get("attributes", {})),
            }
        )
    console.print_json(json.dumps(safe, default=str))
    return safe
