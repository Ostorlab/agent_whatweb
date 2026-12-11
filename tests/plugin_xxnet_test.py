"""Behavioral tests for the XX-Net plugin's landing markers."""

import pathlib
import shutil
import subprocess

import pytest

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_xxnet_check.rb"


def testPlugin_whenXXNetLandingOrLookalikes_matchesOnlyTheProductMarkers() -> None:
    """The exact title and product-namespaced favicon identify XX-Net."""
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
