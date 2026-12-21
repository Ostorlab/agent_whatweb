"""Behavioral tests for the Wallos plugin's product markers and release."""

from __future__ import annotations

import pathlib
import shutil
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_wallos_check.rb"


def testPlugin_whenWallosLandingsOrLookalikes_matchesOnlyTheProductMarkers() -> None:
    """The title, application-name, theme asset and brand block identify Wallos."""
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
