"""Behavioral tests for the GPAC plugin's Server-header release match."""

import pathlib
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_gpac_check.rb"


def testPlugin_whenGpacServerHeadersOrLookalikes_matchesOnlyTheProductHeader() -> None:
    """The Server header identifies GPAC and its release; lookalikes do not."""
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
