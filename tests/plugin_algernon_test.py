"""Behavioral tests for the Algernon plugin's Server header."""

from __future__ import annotations

import pathlib
import shutil
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_algernon_check.rb"


def testPlugin_whenAlgernonOrLookalikeHeaders_matchesOnlyAlgernon() -> None:
    """The default Server header identifies Algernon and its release."""
    assert shutil.which("ruby") is not None, (
        "ruby is required to exercise the Algernon plugin check"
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
