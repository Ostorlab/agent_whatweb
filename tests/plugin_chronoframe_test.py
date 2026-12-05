"""Behavioral tests for the ChronoFrame plugin's product marker.

The Ruby check script loads the plugin with a minimal DSL stand-in, so the
product-specific locale cookie key regexp is exercised without starting the
WhatWeb runtime.
"""

import pathlib
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_chronoframe_check.rb"


def testPlugin_whenChronoFrameLandingOrLookalikes_matchesOnlyTheProductMarker() -> None:
    """The locale cookie key identifies ChronoFrame; lookalikes do not."""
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
