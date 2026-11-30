"""Behavioral tests for the Synaplan plugin's product markers.

The Ruby check script loads the plugin with a minimal DSL stand-in, so the
landing title/Apple-title and title/manifest regexes are exercised without
starting the WhatWeb runtime.
"""

import pathlib
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_synaplan_check.rb"


def testPlugin_whenSynaplanLanding_matchesOnlyTheProductMarkers() -> None:
    """The real landing markers identify Synaplan; title and other-product lookalikes do not."""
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
