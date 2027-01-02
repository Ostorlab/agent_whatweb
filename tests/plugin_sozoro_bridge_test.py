"""Behavioral tests for the Sozoro Bridge CORS header plugin markers."""

from __future__ import annotations

import pathlib
import shutil
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_sozoro_bridge_check.rb"


def testPlugin_whenSozoroBridgeOrLookalikeResponse_matchesOnlySozoroBridge() -> None:
    """The custom expose-header pair identifies Sozoro Bridge."""
    assert shutil.which("ruby") is not None, (
        "ruby is required to exercise the Sozoro Bridge plugin check"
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
