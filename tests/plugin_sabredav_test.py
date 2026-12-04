"""Behavioral tests for the sabre/dav plugin's product markers.

The Ruby check script loads the plugin with a minimal DSL stand-in, so the
header and browser-title regexes are exercised without starting WhatWeb.
"""

import pathlib
import shutil
import subprocess

import pytest

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_sabredav_check.rb"


def testPlugin_whenSabreDAVResponseOrLookalikes_matchesOnlyTheProductMarkers() -> None:
    """The X-Sabre-Version header and browser title identify sabre/dav."""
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
