"""Behavioral tests for the OpenLearnX root status document plugin markers."""

from __future__ import annotations

import pathlib
import shutil
import subprocess

import pytest

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_openlearnx_check.rb"


def testPlugin_whenOpenLearnXRootDocumentsOrLookalikes_matchesOnlyTheProductMarkers() -> (
    None
):
    """The status string and dashboard endpoint paths identify OpenLearnX."""
    ruby = shutil.which("ruby")
    if ruby is None:
        pytest.skip("ruby is required to exercise the OpenLearnX plugin check")
    result = subprocess.run(
        [ruby, str(CHECK_SCRIPT), str(PLUGINS_DIRECTORY)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
