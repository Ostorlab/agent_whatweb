"""Behavioral tests for the PraisonAIUI plugin's product markers.

The Ruby check script loads the plugin with a minimal DSL stand-in, so the
combined bootstrap-marker regex is exercised without starting the WhatWeb
runtime.
"""

import pathlib
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_praisonaiui_check.rb"


def testPlugin_whenPraisonAIUILandingOrLookalikes_matchesOnlyTheProductMarkers() -> (
    None
):
    """Both aiui bootstrap identifiers identify the product; lookalikes do not."""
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
