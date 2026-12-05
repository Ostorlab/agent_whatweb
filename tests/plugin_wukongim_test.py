"""Behavioral tests for the WuKongIM manager plugin markers."""

from __future__ import annotations

import pathlib
import shutil
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_wukongim_check.rb"


def testPlugin_whenWuKongIMOrLookalike401_matchesOnlyWuKongIM() -> None:
    """The manager 401 body and CORS header identify WuKongIM."""
    assert shutil.which("ruby") is not None, (
        "ruby is required to exercise the WuKongIM plugin check"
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
