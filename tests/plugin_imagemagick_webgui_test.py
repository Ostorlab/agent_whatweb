"""Behavioral tests for the ImageMagick WebGUI landing fingerprint."""

from __future__ import annotations

import pathlib
import shutil
import subprocess

import pytest

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_imagemagick_webgui_check.rb"


def testPlugin_whenImageMagickWebGuiLandingOrLookalikes_matchesOnlyTheProductMarkers() -> (
    None
):
    """The exact landing markers and backend root identify the product."""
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
