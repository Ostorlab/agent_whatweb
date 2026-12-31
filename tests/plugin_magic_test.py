"""Behavioral tests for the Magic dashboard fingerprint."""

from __future__ import annotations

import pathlib
import shutil
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_magic_check.rb"


def testPlugin_whenMagicLandingOrLookalikes_matchesOnlyTheDashboard() -> None:
    """The dashboard title and SPA root identify Magic; lookalikes do not."""
    ruby = shutil.which("ruby")
    assert ruby is not None
    result = subprocess.run(
        [
            ruby,
            str(CHECK_SCRIPT),
            str(PLUGINS_DIRECTORY),
        ],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
