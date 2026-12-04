"""Behavioral tests for the Calibre-Web plugin's landing and login markers."""

from __future__ import annotations

import pathlib
import shutil
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_calibreweb_check.rb"


def testPlugin_whenCalibreWebLandingAndLoginOrLookalikes_matchesOnlyTheProduct() -> (
    None
):
    """The Calibre-Web title or navigation brand identifies it.

    CI installs Ruby via ruby/setup-ruby (see .github/workflows/pytest.yml), so
    a missing interpreter is a hard failure rather than a silent skip: all the
    plugin assertions live in the Ruby check script.
    """
    assert shutil.which("ruby") is not None, (
        "ruby is required to exercise the Calibre-Web plugin check"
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
