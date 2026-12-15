"""Behavioral tests for the Shiny for Python plugin's product markers.

The Ruby check loads the plugin with a minimal DSL stand-in, so the landing
manifest and release asset regexes are exercised without starting the WhatWeb
runtime. The agent_whatweb CI image provides Ruby; a machine without it skips.
"""

import pathlib
import shutil
import subprocess

import pytest

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_shiny_python_check.rb"


@pytest.mark.skipif(shutil.which("ruby") is None, reason="ruby is not installed")
def testPlugin_whenShinyPythonLandingOrLookalikes_matchesOnlyTheProductMarkers() -> (
    None
):
    """The 1.9.0/1.10.0/asset pages identify Shiny for Python; lookalikes do not."""
    result = subprocess.run(
        ["ruby", str(CHECK_SCRIPT), str(PLUGINS_DIRECTORY)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
