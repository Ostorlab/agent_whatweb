"""Behavioral tests for the Monoscope plugin's product markers."""

import pathlib
import shutil
import subprocess

import pytest

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_monoscope_check.rb"


@pytest.mark.skipif(
    shutil.which("ruby") is None,
    reason="ruby is required for the WhatWeb plugin check",
)
def testPlugin_whenMonoscopeBuildHeaderOrLoginPage_matchesOnlyTheProductMarkers() -> (
    None
):
    """The build header and the login title identify Monoscope, not a lookalike."""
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
