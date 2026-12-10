"""Behavioral tests for the Microsoft SharePoint Server build-header plugin."""

import pathlib
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = (
    pathlib.Path(__file__).parent / "plugin_microsoft_sharepoint_server_check.rb"
)


def testPlugin_whenShippedSharePointBuildHeadersOrLookalikes_matchesOnlySharePointBuilds() -> (
    None
):
    """MicrosoftSharePointTeamServices identifies SharePoint only when it carries a build."""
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
