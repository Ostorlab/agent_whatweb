"""Behavioral tests for the Pinry plugin's product markers.

The Ruby check loads the plugin with a minimal DSL stand-in, so the landing
regex and lookalike decisions are exercised without starting the WhatWeb
runtime; CI installs Ruby and WhatWeb for the repository checks. When Ruby is
not installed the check is skipped, exactly like the other Ruby plugin checks.
"""

from __future__ import annotations

import pathlib
import shutil
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_pinry_check.rb"


def testPlugin_whenPinryLanding_matchesOnlyTheProductMarkers() -> None:
    """The shipped SPA landing identifies Pinry; lookalikes do not."""
    ruby = shutil.which("ruby")
    if ruby is None:
        import pytest

        pytest.skip("ruby is required for the WhatWeb plugin behavioural test")
    result = subprocess.run(
        [ruby, str(CHECK_SCRIPT), str(PLUGINS_DIRECTORY)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
