"""Behavioral tests for the Apache Pinot plugin's product markers.

The Ruby check loads the plugin with a minimal DSL stand-in, so the landing and
header regexes are exercised without starting the WhatWeb runtime.
"""

import pathlib
import shutil
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_apache_pinot_check.rb"


def testPlugin_whenApachePinotController_matchesOnlyTheProductMarkers() -> None:
    """The Controller landing and headers identify Pinot; lookalikes do not."""
    ruby = shutil.which("ruby")
    assert ruby is not None, (
        "ruby is required to exercise the Apache Pinot plugin check"
    )
    result = subprocess.run(
        [ruby, str(CHECK_SCRIPT), str(PLUGINS_DIRECTORY)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
