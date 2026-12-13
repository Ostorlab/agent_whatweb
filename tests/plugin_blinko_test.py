"""Behavioral tests for the Blinko plugin's landing markers."""

import os
import pathlib
import shutil
import subprocess

import pytest

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_blinko_check.rb"


def testPlugin_whenBlinkoLandingOrLookalikes_matchesOnlyTheProductMarkers() -> None:
    """The exact title plus application-name/description identify Blinko."""
    if shutil.which("ruby") is None:
        if os.environ.get("CI"):
            pytest.fail("ruby is required in CI for WhatWeb plugin validation")
        pytest.skip("ruby is required for the WhatWeb plugin behavioural test")
    result = subprocess.run(
        ["ruby", str(CHECK_SCRIPT), str(PLUGINS_DIRECTORY)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
