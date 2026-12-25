"""Behavioral tests for the HarnessRouter console plugin's product markers.

The Ruby check loads the plugin with a minimal DSL stand-in, so the title and
application-name markers and their lookalikes are exercised without starting
WhatWeb. When Ruby is not installed the check is skipped, exactly like the
other Ruby plugin checks; CI installs Ruby and WhatWeb for the repository
checks.
"""

from __future__ import annotations

import pathlib
import shutil
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_harnessrouter_check.rb"


def testPlugin_whenHarnessRouterPageOrLookalikes_matchesOnlyTheProductMarkers() -> None:
    """The exact console title and application name identify HarnessRouter."""
    ruby = shutil.which("ruby")
    if ruby is None:
        import pytest

        pytest.skip("ruby is required for the WhatWeb plugin behavioural test")
    result = subprocess.run(
        [
            ruby,
            str(CHECK_SCRIPT),
            str(PLUGINS_DIRECTORY),
        ],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
