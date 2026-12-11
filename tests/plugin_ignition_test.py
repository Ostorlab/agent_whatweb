"""Behavioral tests for the Ignition Gateway plugin's landing markers.

The Ruby check script loads the plugin with a minimal DSL stand-in, so the
import-map and asset markers are exercised without starting the WhatWeb
runtime.
"""

import pathlib
import shutil
import subprocess

import pytest

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_ignition_check.rb"


def testPlugin_whenIgnitionLandingOrLookalikes_matchesOnlyTheProductMarkers() -> None:
    """The import map and asset identify Ignition; lookalikes do not."""
    if shutil.which("ruby") is None:
        pytest.skip("ruby is required for the WhatWeb plugin behavioural test")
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
