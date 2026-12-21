"""Behavioral tests for the Tapflow plugin's product markers."""

from __future__ import annotations

import pathlib
import shutil
import subprocess

import pytest

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_tapflow_check.rb"


def testPlugin_whenTapflowLandingsOrLookalikes_matchesOnlyTheProductMarkers() -> None:
    """The title, root element and dashboard bundle markers identify Tapflow."""
    ruby = shutil.which("ruby")
    if ruby is None:
        pytest.skip("ruby is required for the WhatWeb plugin behavioural test")
    result = subprocess.run(
        [ruby, str(CHECK_SCRIPT), str(PLUGINS_DIRECTORY)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
