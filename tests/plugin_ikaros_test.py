"""Behavioral tests for the Ikaros plugin's product markers."""

import pathlib
import shutil
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_ikaros_check.rb"


def testPlugin_whenIkarosLandingOrLookalikes_matchesOnlyTheProductMarkers() -> None:
    """The title and default-home heading identify Ikaros; lookalikes do not."""
    assert shutil.which("ruby") is not None, (
        "ruby is required to exercise the Ikaros plugin check"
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
