"""Behavioral tests for the EleSync plugin's product markers.

The Ruby check loads the plugin with a minimal DSL stand-in, so the landing
regex is exercised without starting the WhatWeb runtime.
"""

import pathlib
import shutil
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_elesync_check.rb"


def testPlugin_whenEleSyncDashboardOrLogin_matchesOnlyTheProductMarkers() -> None:
    """The dashboard and login documents identify EleSync; lookalikes do not."""
    ruby = shutil.which("ruby")
    assert ruby is not None, "ruby is required to exercise the EleSync plugin check"
    result = subprocess.run(
        [ruby, str(CHECK_SCRIPT), str(PLUGINS_DIRECTORY)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
