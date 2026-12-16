"""Behavioral tests for the ChurchCRM plugin's document-title marker."""

import pathlib
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_churchcrm_check.rb"


def testPlugin_whenChurchCrmTitleOrLookalikes_matchesOnlyTheProductTitle() -> None:
    """The 'ChurchCRM:' title prefix identifies ChurchCRM; lookalikes do not."""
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
