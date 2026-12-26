"""Behavioral tests for the Ycode plugin's landing markers."""

from __future__ import annotations

import pathlib
import shutil
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_ycode_check.rb"


def testPlugin_whenYcodeLandingOrLookalikes_matchesOnlyTheProductMarkers() -> None:
    """The generator meta and the Made in Ycode comment identify Ycode."""
    ruby = shutil.which("ruby")
    assert ruby is not None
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
