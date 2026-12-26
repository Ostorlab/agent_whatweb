"""Behavioral tests for the Ycode plugin's landing markers."""

from __future__ import annotations

import pathlib
import shutil
import subprocess

import pytest

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_ycode_check.rb"


def testPlugin_whenYcodeLandingOrLookalikes_matchesOnlyTheProductMarkers() -> None:
    """The generator meta and the Made in Ycode comment identify Ycode."""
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
