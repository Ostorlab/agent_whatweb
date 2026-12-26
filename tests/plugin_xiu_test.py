"""Behavioral tests for the Xiu plugin's v1 management API usage document."""

import pathlib
import shutil
import subprocess

import pytest

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_xiu_check.rb"


def testPlugin_whenXiuUsageDocumentOrLookalikes_matchesOnlyTheProductDocument() -> None:
    """The v1 usage document identifies Xiu and rejects partial lookalikes."""
    if shutil.which("ruby") is None:
        pytest.skip("ruby not available")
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
