"""Clean, monochrome rich-table rendering for search results."""

from rich.console import Console
from rich.table import Table

console = Console()


def _flatten(value):
    if isinstance(value, list):
        if len(value) == 1:
            return str(value[0])
        return ", ".join(str(v) for v in value)
    return "" if value is None else str(value)


def render_table(entries, title: str = "Results"):
    """Print entries (list of {dn, attributes}) as a monochrome rich table."""
    if not entries:
        console.print("[yellow][!] No results found.[/yellow]")
        return

    attr_keys = []
    for e in entries:
        for k in e.get("attributes", {}):
            if k not in attr_keys:
                attr_keys.append(k)

    table = Table(title=title, show_lines=False, header_style="bold white")
    table.add_column("DN", overflow="fold")
    for key in attr_keys:
        table.add_column(key, overflow="fold")

    for e in entries:
        row = [e.get("dn", "")]
        for key in attr_keys:
            row.append(_flatten(e.get("attributes", {}).get(key)))
        table.add_row(*row)

    console.print(table)
    console.print(f"\n[bold]{len(entries)}[/bold] entries returned.")
