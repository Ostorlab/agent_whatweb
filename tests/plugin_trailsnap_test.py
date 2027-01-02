"""Behavioral tests for the TrailSnap boot-splash landing plugin markers."""

from __future__ import annotations

import pathlib
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_trailsnap_check.rb"


def testPlugin_whenTrailSnapLandingOrLookalike_matchesOnlyTrailSnap() -> None:
    """The shipped boot-splash landing markers identify TrailSnap."""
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
