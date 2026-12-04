"""Behavioral tests for the Dgraph plugin's Alpha landing marker.

The Ruby check script loads the plugin with a minimal DSL stand-in, so the
landing-body regex is exercised without starting the WhatWeb runtime.
"""

import pathlib
import shutil
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_dgraph_check.rb"


def testPlugin_whenDgraphAlphaLandingOrLookalikes_matchesOnlyTheProductMarker() -> None:
    """The Dgraph Alpha landing sentence identifies the product; lookalikes do not."""
    assert shutil.which("ruby") is not None, (
        "ruby is required to run plugin_dgraph_test.py; the Dgraph plugin "
        "check is written in Ruby"
    )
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
