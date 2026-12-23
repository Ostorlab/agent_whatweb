"""Behavioral tests for the Gitea plugin's product and release markers."""

import pathlib
import shutil
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_gitea_check.rb"


def testPlugin_whenGiteaLandingOrLookalikes_matchesOnlyTheProductMarkers() -> None:
    """The author metadata plus vendor footer identify Gitea; lookalikes do not."""
    assert shutil.which("ruby") is not None, (
        "ruby is required to exercise the Gitea plugin check"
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
