"""Odin CLI entry point.

Odin sacrificed an eye for knowledge. You won't have to.
by pr1m4l
"""

import click

from odin import __version__
from odin.commands.probe import probe_cmd
from odin.commands.search import search_cmd
from odin.commands.users import users_cmd
from odin.commands.computers import computers_cmd
from odin.commands.groups import groups_cmd
from odin.commands.admins import admins_cmd
from odin.commands.kerb import kerb_cmd
from odin.commands.asrep import asrep_cmd
from odin.commands.disabled import disabled_cmd
from odin.commands.enable import enable_cmd
from odin.commands.disable import disable_cmd
from odin.commands.setpwd import setpwd_cmd
from odin.commands.addgroup import addgroup_cmd
from odin.commands.dcsync_check import dcsync_check_cmd


@click.group(
    help=(
        "Odin - Active Directory LDAP enumeration and manipulation tool.\n\n"
        "Odin sacrificed an eye for knowledge. You won't have to.\n"
        "by pr1m4l"
    )
)
@click.version_option(version=__version__, prog_name="odin")
def cli():
    pass


cli.add_command(probe_cmd)
cli.add_command(search_cmd)
cli.add_command(users_cmd)
cli.add_command(computers_cmd)
cli.add_command(groups_cmd)
cli.add_command(admins_cmd)
cli.add_command(kerb_cmd)
cli.add_command(asrep_cmd)
cli.add_command(disabled_cmd)
cli.add_command(enable_cmd)
cli.add_command(disable_cmd)
cli.add_command(setpwd_cmd)
cli.add_command(addgroup_cmd)
cli.add_command(dcsync_check_cmd)


def main():
    cli()


if __name__ == "__main__":
    main()
