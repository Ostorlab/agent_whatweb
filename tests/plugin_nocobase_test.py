"""Behavioral tests for the NocoBase plugin's runtime-configuration markers."""

from __future__ import annotations

import pathlib
import shutil
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_nocobase_check.rb"


def testPlugin_whenNocoBaseLandingsOrLookalikes_matchesOnlyTheProductMarkers() -> None:
    """The three runtime configuration assignments identify NocoBase."""
    ruby = shutil.which("ruby")
    assert ruby is not None
    result = subprocess.run(
        [ruby, str(CHECK_SCRIPT), str(PLUGINS_DIRECTORY)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
