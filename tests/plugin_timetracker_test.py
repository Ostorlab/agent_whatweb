"""Behavioral tests for the TimeTracker plugin's login-page match."""

import pathlib
import shutil
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_timetracker_check.rb"


def testPlugin_whenTimeTrackerLoginsOrLookalikes_matchesOnlyTheProductLogin() -> None:
    """The logo asset and product heading identify TimeTracker; lookalikes do not."""
    assert shutil.which("ruby") is not None, (
        "ruby is required to exercise the TimeTracker plugin check"
    )
    result = subprocess.run(
        [
            "ruby",
            str(CHECK_SCRIPT),
            str(PLUGINS_DIRECTORY),
        ],
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
