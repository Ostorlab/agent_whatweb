"""Behavioral tests for the Data-Analysis-Agent landing fingerprint."""

from __future__ import annotations

import pathlib
import shutil
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_data_analysis_agent_check.rb"


def testPlugin_whenDataAnalysisAgentLandingsOrLookalikes_matchesOnlyTheProductMarkers() -> (
    None
):
    """The tagline element, app.title, MCP action and bootstrap asset identify the product."""
    ruby = shutil.which("ruby")
    assert ruby is not None
    result = subprocess.run(
        [ruby, str(CHECK_SCRIPT), str(PLUGINS_DIRECTORY)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
