"""Behavioral tests for the Mirth Connect family plugin's landing markers.

The Ruby check script loads the plugin with a minimal DSL stand-in, so the
identity regex is exercised without starting the WhatWeb runtime.
"""

from __future__ import annotations

import pathlib
import shutil
import subprocess

import pytest

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_mirth_connect_check.rb"


@pytest.mark.skipif(
    shutil.which("ruby") is None,
    reason="ruby is not installed in this environment; CI runs the check with ruby 3.4",
)
def testPlugin_whenMirthFamilyLanding_matchesProductAndRejectsLookalikes() -> None:
    """The shared product landing markers identify the family; lookalikes do not."""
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
