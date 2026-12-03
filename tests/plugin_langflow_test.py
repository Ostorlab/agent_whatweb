"""Behavioral tests for the Langflow plugin's product marker.

The Ruby check script loads the plugin with a minimal DSL stand-in, so the
landing-title regex is exercised without starting the WhatWeb runtime.
"""

import pathlib
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_langflow_check.rb"


def testPlugin_whenLangflowLandingOrLookalikes_matchesOnlyTheProductTitle() -> None:
    """The Langflow landing title identifies the product; lookalikes do not."""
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
