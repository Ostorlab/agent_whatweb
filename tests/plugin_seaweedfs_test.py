"""Behavioral tests for the SeaweedFS plugin's product markers."""

import pathlib
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_seaweedfs_check.rb"


def testPlugin_whenSeaweedfsLandingOrLookalikes_matchesOnlyTheProductMarkers() -> None:
    """The Server header and Filer title identify SeaweedFS; lookalikes do not."""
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
