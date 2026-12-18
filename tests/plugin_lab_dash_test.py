"""Behavioral tests for the Lab Dash plugin's product markers."""

import pathlib
import shutil
import subprocess

import pytest

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_lab_dash_check.rb"


def testPlugin_whenLabDashLandingsOrLookalikes_matchesOnlyTheProductMarkers() -> None:
    """The landing title plus a shipped frontend asset identify Lab Dash."""
    if shutil.which("ruby") is None:
        pytest.skip("ruby is not installed in this test environment")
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
