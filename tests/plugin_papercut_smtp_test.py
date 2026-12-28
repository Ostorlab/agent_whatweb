"""Behavioral tests for the Papercut-SMTP plugin's product markers.

The Ruby check script loads the plugin with the shared DSL stand-in, so the
title+app-root match and the old 7.x lookalike are exercised without starting
the WhatWeb runtime.
"""

import pathlib
import shutil
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_papercut_smtp_check.rb"


def testPlugin_whenPapercutSmtpLandingOrLookalikes_matchesOnlyTheProductMarkers() -> (
    None
):
    """The shipped title and app-root identify Papercut SMTP, not 7.x or prose."""
    assert shutil.which("ruby") is not None, (
        "ruby is required to exercise the Papercut-SMTP plugin check"
    )
    result = subprocess.run(
        [
            "ruby",
            str(CHECK_SCRIPT),
            str(PLUGINS_DIRECTORY),
        ],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
