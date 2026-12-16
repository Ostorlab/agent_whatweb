"""Behavioral tests for the One API plugin's product markers.

The Ruby check loads the plugin with a minimal DSL stand-in, so the landing
regexes are exercised without starting the WhatWeb runtime. When
``WHATWEB_BINARY`` is set it also runs the real WhatWeb runtime over the same
fixtures.
"""

import pathlib
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_one_api_check.rb"


def testPlugin_whenOneApiLandingOrLookalikes_matchesOnlyTheProductMarkers() -> None:
    """The released landing identifies One API; title/icon-only lookalikes do not."""
    result = subprocess.run(
        ["ruby", str(CHECK_SCRIPT), str(PLUGINS_DIRECTORY)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
