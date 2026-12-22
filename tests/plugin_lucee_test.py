"""Behavioral tests for the Lucee fingerprint."""

import pathlib
import shutil
import subprocess

import pytest

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_lucee_check.rb"


def testPlugin_whenLuceeWelcomeOrErrorPage_matchesNameAndRelease() -> None:
    """The welcome and error pages identify Lucee; an application page does not."""
    if shutil.which("ruby") is None:
        pytest.skip("ruby is required for the WhatWeb plugin behavioural test")
    result = subprocess.run(
        ["ruby", str(CHECK_SCRIPT), str(PLUGINS_DIRECTORY)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr


def testPlugin_whenAdministratorMarkerIsBroken_failsCheck(
    tmp_path: pathlib.Path,
) -> None:
    """The check exits non-zero when only the administrator landing marker deviates."""
    if shutil.which("ruby") is None:
        pytest.skip("ruby is required for the WhatWeb plugin behavioural test")
    plugin_source = (PLUGINS_DIRECTORY / "lucee.rb").read_text(encoding="utf-8")
    broken_source = plugin_source.replace(
        ':text => "Lucee Web Administrator"', ':text => "Lucee Web Administratr"'
    )
    assert broken_source != plugin_source
    (tmp_path / "lucee.rb").write_text(broken_source, encoding="utf-8")

    result = subprocess.run(
        ["ruby", str(CHECK_SCRIPT), str(tmp_path)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert result.returncode != 0
    assert "administrator landing page: expected matched=true, got false" in (
        result.stdout + result.stderr
    )
