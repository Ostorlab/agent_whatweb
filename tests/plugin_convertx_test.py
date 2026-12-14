"""Behavioral tests for the ConvertX plugin's product markers.

The Ruby check loads the plugin with a minimal DSL stand-in, so the landing
and JSON regexes plus the release footer are exercised without starting the
WhatWeb runtime.
"""

import pathlib
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_convertx_check.rb"


def testPlugin_whenConvertXLandingOrLookalikes_matchesOnlyTheProductMarkers() -> None:
    """The setup/login/JSON pages identify ConvertX; lookalikes do not."""
    result = subprocess.run(
        ["ruby", str(CHECK_SCRIPT), str(PLUGINS_DIRECTORY)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
