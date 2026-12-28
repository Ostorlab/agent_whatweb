"""Behavioral tests for the Leed plugin's product markers and version extraction.

The Ruby check script loads the plugin with the shared DSL stand-in, so the
description+logo match and the version-block extraction are exercised without
starting the WhatWeb runtime.
"""

import pathlib
import shutil
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_leed_check.rb"


def testPlugin_whenLeedLandingOrLookalikes_matchesOnlyTheProductMarkers() -> None:
    """The landing pair identifies Leed and the version block supplies the release."""
    assert shutil.which("ruby") is not None, (
        "ruby is required to exercise the Leed plugin check"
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
