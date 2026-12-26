"""Behavioral tests for the Adminer plugin's login-page fingerprint and version."""

from __future__ import annotations

import pathlib
import shutil
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_adminer_check.rb"


def testPlugin_whenAdminerLoginOrLookalike_matchesOnlyTheProductAndVersion() -> None:
    """The login markers identify Adminer and extract the observed version."""
    ruby = shutil.which("ruby")
    assert ruby is not None, "ruby is required for the WhatWeb plugin behavioural test"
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
