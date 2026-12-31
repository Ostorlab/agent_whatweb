"""Behavioral tests for the Citrix NetScaler plugin's landing and CSP markers."""

import pathlib
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_citrix_netscaler_check.rb"


def testPlugin_whenNetScalerLandingOrLookalikes_matchesOnlyTheProductMarkers() -> None:
    """The CSP tokens and legacy product markers identify NetScaler; lookalikes do not."""
    result = subprocess.run(
        ["ruby", str(CHECK_SCRIPT), str(PLUGINS_DIRECTORY)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
