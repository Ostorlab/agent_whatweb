"""Behavioral tests for the Tinyauth plugin's application-shell markers."""

import pathlib
import shutil
import subprocess

import pytest

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_tinyauth_check.rb"


def testPlugin_whenTinyauthLandingOrLookalikes_matchesOnlyTheProductShell() -> None:
    """The application shell identifies Tinyauth and rejects partial lookalikes."""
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
