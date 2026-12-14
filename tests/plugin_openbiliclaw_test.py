"""Behavioral tests for the OpenBiliClaw plugin's product markers."""

import pathlib
import shutil
import subprocess

import pytest

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_openbiliclaw_check.rb"


def testPlugin_whenOpenBiliclawLandingsOrLookalikes_matchesOnlyTheProductMarkers() -> (
    None
):
    """The desktop, setup and mobile landings identify the product; lookalikes do not."""
    if shutil.which("ruby") is None:
        pytest.skip("ruby is required for the WhatWeb plugin behavioural test")
    result = subprocess.run(
        ["ruby", str(CHECK_SCRIPT), str(PLUGINS_DIRECTORY)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
