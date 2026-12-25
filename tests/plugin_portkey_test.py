"""Behavioral tests for the Portkey AI Gateway plugin's product markers.

The Ruby check script loads the plugin with a minimal DSL stand-in, so the
root-body and local-UI-title regexes are exercised without starting WhatWeb.
"""

import pathlib
import shutil
import subprocess

import pytest

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_portkey_check.rb"


def testPlugin_whenPortkeyResponseOrLookalikes_matchesOnlyTheProductMarkers() -> None:
    """The constant root body and local UI title identify Portkey AI Gateway."""
    if shutil.which("ruby") is None:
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
