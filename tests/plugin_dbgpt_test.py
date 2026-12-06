"""Behavioral tests for the DB-GPT plugin's product markers.

The Ruby check script loads the plugin with a minimal DSL stand-in, so the
landing markers are exercised without starting WhatWeb.
"""

import os
import pathlib
import shutil
import subprocess

import pytest

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_dbgpt_check.rb"


def testPlugin_whenDbgptLandingsOrLookalikes_matchesOnlyTheProductMarkers() -> None:
    """The exported DB-GPT console landing identifies the product."""
    if shutil.which("ruby") is None:
        if os.environ.get("CI") is not None:
            pytest.fail("ruby is required to exercise the DB-GPT plugin check in CI")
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
