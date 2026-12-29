# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

import click
from commands.config import config
from commands.cache import cache
from commands.filesystems import filesystems
from commands.ad import ad
from commands.schedulers import schedulers
from commands.pcs import pcs
from commands.prefix_lists import prefix_lists
from commands.nodes import nodes
from commands.notifications import notifications
from commands.login_nodes import login_nodes
from commands.userprefs import userprefs
from commands.hardware_profiles import hardware_profile, usb_profile
from commands.placement_history import placement_history
from commands.keys import keys
from commands.crypto import crypto
from commands.logs import logs
from commands.mirror import mirror
from commands.db import db
from commands.support import support
from commands.sso import sso
from commands.tui import tui
from commands.cert import cert

from utils.logger import SocaLogger
import os

@click.group()
@click.pass_context
def cli(ctx):
    """EDH cluster administration CLI."""
    # Log file is located in the user's home directory
    _log_file_location = f"{os.path.expanduser('~')}/.soca/edhctl.log"
    logger = SocaLogger().rotating_file_handler(file_path=_log_file_location)
    ctx.obj = {'logger': logger}


cli.add_command(config)
cli.add_command(cache)
cli.add_command(filesystems)
cli.add_command(ad)
cli.add_command(schedulers)
cli.add_command(pcs)
cli.add_command(prefix_lists)
cli.add_command(nodes)
cli.add_command(notifications)
cli.add_command(login_nodes)
cli.add_command(userprefs)
cli.add_command(hardware_profile)
cli.add_command(usb_profile)
cli.add_command(placement_history)
cli.add_command(keys)
cli.add_command(crypto)
cli.add_command(logs)
cli.add_command(mirror)
cli.add_command(db)
cli.add_command(support)
cli.add_command(sso)
cli.add_command(tui)
cli.add_command(cert)

if __name__ == "__main__":
    cli(obj={}, prog_name="edhctl")