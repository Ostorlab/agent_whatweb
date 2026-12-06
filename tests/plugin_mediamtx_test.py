"""Behavioral tests for the MediaMTX plugin's exact Server-header match."""

import pathlib
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_mediamtx_check.rb"


def testPlugin_whenMediaMtxServerHeadersOrLookalikes_matchesOnlyTheProductHeader() -> (
    None
):
    """The exact Server header identifies MediaMTX; lookalikes do not."""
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
