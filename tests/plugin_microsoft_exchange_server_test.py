"""Behavioral tests for the Microsoft Exchange Server X-OWA-Version plugin."""

import pathlib
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = (
    pathlib.Path(__file__).parent / "plugin_microsoft_exchange_server_check.rb"
)


def testPlugin_whenShippedExchangeBuildHeadersOrLookalikes_matchesOnlyExchangeBuilds() -> (
    None
):
    """X-OWA-Version identifies Exchange only when it carries a 15.x build."""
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
