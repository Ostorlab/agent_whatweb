"""Behavioral tests for the Daily Stock Analysis plugin's product markers.

The Ruby check loads the plugin with the shared DSL stand-in, so the landing
regexes are exercised without starting WhatWeb. When ``WHATWEB_BINARY`` is set
the same fixtures also run through the real WhatWeb runtime.
"""

import pathlib
import shutil
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_daily_stock_analysis_check.rb"


def testPlugin_whenDailyStockAnalysisLandingOrLookalikes_matchesOnlyTheProductMarkers() -> (
    None
):
    """The dsa-web title, theme bootstrap and root mount identify the product."""
    ruby = shutil.which("ruby")
    assert ruby is not None, (
        "ruby is required to exercise the Daily Stock Analysis plugin check"
    )
    result = subprocess.run(
        [ruby, str(CHECK_SCRIPT), str(PLUGINS_DIRECTORY)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
