"""Behavioral tests for the ICTBroadcast plugin's product markers.

The Ruby check loads the plugin with a minimal DSL stand-in, so the landing
regex is exercised without starting the WhatWeb runtime. When
``WHATWEB_BINARY`` is set it can also run the real WhatWeb runtime over the same
fixtures.
"""

import pathlib
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_ictbroadcast_check.rb"


def testPlugin_whenIctBroadcastLandingOrLookalikes_matchesOnlyTheProductMarkers() -> (
    None
):
    """The login landings identify ICTBroadcast; marketing lookalikes do not."""
    result = subprocess.run(
        ["ruby", str(CHECK_SCRIPT), str(PLUGINS_DIRECTORY)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
