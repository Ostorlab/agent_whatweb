"""Behavioral tests for the Microsoft Exchange Server plugin's header markers."""

import pathlib
import shutil
import subprocess

import pytest

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_microsoft_exchange_check.rb"


def testPlugin_whenExchangeBuildHeaderOrLookalikes_matchesOnlyCanonicalBuilds() -> None:
    """The plugin extracts a canonical four-part X-OWA-Version and nothing else."""
    if shutil.which("ruby") is None:
        pytest.skip("Ruby is required for the Microsoft Exchange plugin check")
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
