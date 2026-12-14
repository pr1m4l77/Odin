"""Odin ASCII banner, shown on every run."""

from rich.console import Console

console = Console()

BANNER = r"""
  ____  _____ _____ _   _
 / __ \|  __ \_   _| \ | |
| |  | | |  | || | |  \| |
| |  | | |  | || | | . ` |
| |__| | |__| || |_| |\  |
 \____/|_____/_____|_| \_|
"""

TAGLINE = "Odin sacrificed an eye for knowledge. You won't have to."
AUTHOR = "by pr1m4l"


def show_banner() -> None:
    """Print the Odin banner to stderr-safe stdout via rich console."""
    console.print(BANNER, style="bold white")
    console.print(f"  {TAGLINE}", style="dim")
    console.print(f"  {AUTHOR}\n", style="dim italic")
