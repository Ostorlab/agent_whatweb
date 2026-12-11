"""Behavioral tests for the XWiki Platform plugin's page markers and version.

The Ruby check script loads the plugin with a minimal DSL stand-in, so the
footers are exercised without starting the WhatWeb runtime.
"""

import pathlib
import shutil
import subprocess

import pytest

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_xwiki_platform_check.rb"


def testPlugin_whenXwikiFootersOrLookalikes_matchesOnlyTheProductMarkers() -> None:
    """The XWiki Platform markers identify the product and extract the release."""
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
