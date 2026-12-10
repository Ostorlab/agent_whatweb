"""Behavioral tests for the MagnusBilling plugin's landing markers."""

import os
import pathlib
import shutil
import subprocess

import pytest

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_magnusbilling_check.rb"


def testPlugin_whenMagnusBillingLandingsOrLookalikes_matchesOnlyTheProductMarkers() -> (
    None
):
    """The MagnusBilling single-page landing identifies the product."""
    if shutil.which("ruby") is None:
        if os.environ.get("CI") is not None:
            pytest.fail(
                "ruby is required to exercise the MagnusBilling plugin check in CI"
            )
        pytest.skip("ruby is not available in this test environment")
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
