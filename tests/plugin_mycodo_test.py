"""Behavioral tests for the Mycodo plugin's release-bearing landing match."""

import pathlib
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_mycodo_check.rb"


def testPlugin_whenShippedMycodoLandingsOrLookalikes_matchesOnlyTheProductMarkers() -> (
    None
):
    """The shipped meta and title identify Mycodo; body-only mentions do not."""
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
