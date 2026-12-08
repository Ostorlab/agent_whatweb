"""Behavioral tests for the Apereo CAS plugin's login-page release match."""

import pathlib
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_apereo_cas_check.rb"


def testPlugin_whenShippedCasLoginPagesOrLookalikes_matchesOnlyTheProductMarkers() -> (
    None
):
    """The CAS title and footer identify Apereo CAS; a body mention does not."""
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
