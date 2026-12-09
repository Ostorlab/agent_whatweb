"""Behavioral tests for the GeoServer 3.x login landing plugin."""

from __future__ import annotations

import pathlib
import shutil
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_geoserver_check.rb"


def testPlugin_whenGeoServerLoginOrLookalike_matchesOnlyGeoServer() -> None:
    """The 3.x login markers identify GeoServer and reject title-only pages."""
    assert shutil.which("ruby") is not None, (
        "ruby is required to exercise the GeoServer plugin check"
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
