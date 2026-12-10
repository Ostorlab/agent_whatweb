"""Behavioral tests for the Microsoft SharePoint Server plugin's header markers."""

import pathlib
import shutil
import subprocess

import pytest

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = (
    pathlib.Path(__file__).parent / "plugin_microsoft_sharepoint_server_check.rb"
)


def testPlugin_whenSharePointBuildHeaderOrLookalikes_matchesOnlyCanonicalBuilds() -> (
    None
):
    """The plugin extracts a canonical four-part SharePoint build and nothing else."""
    if shutil.which("ruby") is None:
        pytest.skip("Ruby is required for the Microsoft SharePoint plugin check")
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
