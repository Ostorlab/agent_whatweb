"""Behavioral tests for the Deepword plugin's landing markers.

The Ruby check script loads the plugin with a minimal DSL stand-in, so the
landing title and editor-script regex is exercised without starting the
WhatWeb runtime.
"""

import pathlib
import shutil
import subprocess

import pytest

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_cloudcmd_editors_check.rb"


def testPlugin_whenDeepwordLandingOrLookalikes_matchesOnlyTheProductMarkers() -> None:
    """The exact title and editor script identify Deepword; lookalikes do not."""
    if shutil.which("ruby") is None:
        pytest.skip("ruby is required for the WhatWeb plugin behavioural test")
    result = subprocess.run(
        [
            "ruby",
            str(CHECK_SCRIPT),
            str(PLUGINS_DIRECTORY),
            "deepword",
        ],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
