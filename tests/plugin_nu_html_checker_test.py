"""Behavioral tests for the Nu Html Checker plugin's landing match."""

import pathlib
import shutil
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_nu_html_checker_check.rb"


def testPlugin_whenNuHtmlCheckerLandingsOrLookalikes_matchesOnlyTheProductLanding() -> (
    None
):
    """The landing title and heading identify the checker; lookalikes do not."""
    assert shutil.which("ruby") is not None, (
        "ruby is required to exercise the Nu Html Checker plugin check"
    )
    result = subprocess.run(
        [
            "ruby",
            str(CHECK_SCRIPT),
            str(PLUGINS_DIRECTORY),
        ],
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
