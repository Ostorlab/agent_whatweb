"""Behavioral tests for the WP Rocket plugin's generator-meta markers.

The Ruby check script loads the plugin with a minimal DSL stand-in, so the
generator regexes and release extraction are exercised without starting the
WhatWeb runtime.
"""

import pathlib
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_wp_rocket_check.rb"


def testPlugin_whenWpRocketGeneratorOrLookalikes_matchesOnlyTheProductMarkers() -> None:
    """The generator meta identifies WP Rocket; lookalikes and prose do not."""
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
