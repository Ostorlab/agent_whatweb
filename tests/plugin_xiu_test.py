"""Behavioral tests for the Xiu plugin's v1 management API usage document."""

from __future__ import annotations

import pathlib
import shutil
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_xiu_check.rb"


def testPlugin_whenXiuUsageDocumentOrLookalikes_matchesOnlyTheProductDocument() -> None:
    """The v1 usage markers identify Xiu and reject partial lookalikes."""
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
