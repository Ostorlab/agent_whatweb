"""Behavioral tests for the OpenL Studio landing markers."""

import pathlib
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_openl_studio_check.rb"


def testPlugin_whenOpenlStudioLandingsOrLookalikes_matchesOnlyTheProduct() -> None:
    """The landing title plus a product marker identify OpenL Studio."""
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
