"""Behavioral tests for the Youtube-dl-REST plugin's landing match."""

import pathlib
import shutil
import subprocess

import pytest

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_youtube_dl_rest_check.rb"


def testPlugin_whenYoutubeDlRestLandingsOrLookalikes_matchesOnlyTheProduct() -> None:
    """The shipped bundle and handler links identify the product; lookalikes do not."""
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
        timeout=180,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
