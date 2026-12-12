"""Behavioral tests for the goshs plugin's landing markers."""

import pathlib
import shutil
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_goshs_check.rb"


def testPlugin_whenGoshsLandingOrLookalikes_matchesOnlyTheProductMarkers() -> None:
    """The product title plus the logo identify goshs and expose the release."""
    if shutil.which("ruby") is None:
        return
    result = subprocess.run(
        ["ruby", str(CHECK_SCRIPT), str(PLUGINS_DIRECTORY)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
