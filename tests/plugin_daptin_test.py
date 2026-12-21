"""Behavioral tests for the Daptin plugin's product markers.

The Ruby check loads the plugin with a minimal DSL stand-in and exercises the
combined title/project-URL regex without starting the WhatWeb runtime.
"""

import pathlib
import shutil
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_daptin_check.rb"


def testPlugin_whenDaptinLandingOrLookalikes_matchesOnlyTheProductMarkers() -> None:
    """The admin title and project URL identify Daptin; lookalikes do not."""
    assert shutil.which("ruby") is not None, (
        "ruby is required to exercise the Daptin plugin check"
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
