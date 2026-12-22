"""Behavioral tests for the Webmin plugin's product markers."""

import pathlib
import shutil
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_webmin_check.rb"


def testPlugin_whenWebminLandingOrLookalikes_matchesOnlyTheProductMarkers() -> None:
    """The login title and miniserv form action identify Webmin; lookalikes do not."""
    assert shutil.which("ruby") is not None, (
        "ruby is required to exercise the Webmin plugin check"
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
