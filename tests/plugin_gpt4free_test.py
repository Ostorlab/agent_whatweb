"""Behavioral tests for the GPT4Free plugin's landing markers."""

from __future__ import annotations

import pathlib
import shutil
import subprocess

import pytest

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_gpt4free_check.rb"


def testPlugin_whenGpt4FreeLandingsOrLookalikes_matchesOnlyTheProductMarkers() -> None:
    """The GUI title plus og:site_name, or the /v1 API title, identify gpt4free."""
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
