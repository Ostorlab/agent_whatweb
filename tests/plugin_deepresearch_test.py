"""Behavioral tests for the DeepResearch plugin's product markers.

The Ruby check script loads the plugin with a minimal DSL stand-in, so the
landing title/panel regex and the operator Basic challenge regex are exercised
without starting the WhatWeb runtime.
"""

import pathlib
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_deepresearch_check.rb"


def testPlugin_whenDeepResearchLandingOrChallenge_matchesOnlyTheProductMarkers() -> (
    None
):
    """The landing panels and the Basic challenge identify DeepResearch; lookalikes do not."""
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
