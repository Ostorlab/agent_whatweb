"""Behavioral tests for the Alerta plugin's product markers.

The Ruby check script loads the plugin with a minimal DSL stand-in, so the
combined API-index and console regexes are exercised without starting the
WhatWeb runtime.
"""

import pathlib
import shutil
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_alerta_check.rb"


def testPlugin_whenAlertaLandingOrLookalikes_matchesOnlyTheProductMarkers() -> None:
    """The API index and console metadata identify Alerta; lookalikes do not."""
    assert shutil.which("ruby") is not None, (
        "ruby is required to exercise the Alerta plugin check"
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
