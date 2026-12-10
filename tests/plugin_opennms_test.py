"""Behavioral tests for the OpenNMS plugin's login-page markers.

The Ruby check script loads the plugin with a minimal DSL stand-in, so the
login markers are exercised without starting the WhatWeb runtime.
"""

import pathlib
import shutil
import subprocess

import pytest

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_opennms_check.rb"


def testPlugin_whenOpenNmsLoginOrLookalikes_matchesOnlyTheProductMarkers() -> None:
    """The login markers identify OpenNMS; lookalikes do not."""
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
