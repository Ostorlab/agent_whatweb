"""Behavioral tests for the Komodo Core plugin's landing markers."""

import pathlib
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_komodo_core_check.rb"


def testPlugin_whenKomodoCoreLandingOrLookalikes_matchesOnlyTheProductMarkers() -> (
    None
):
    """The shipped index identifies Komodo Core; generic SPAs do not."""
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
