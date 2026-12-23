"""Behavioral tests for the OpenDeepWiki plugin's product markers.

The Ruby check loads the plugin with the shared DSL stand-in, so the landing
regexes are exercised without starting WhatWeb. When ``WHATWEB_BINARY`` is set
the same fixtures also run through the real WhatWeb runtime.
"""

import pathlib
import shutil
import subprocess

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_opendeepwiki_check.rb"


def testPlugin_whenOpenDeepWikiLandingOrLookalikes_matchesOnlyTheProductMarkers() -> (
    None
):
    """The title plus application metadata identify OpenDeepWiki; lookalikes do not."""
    ruby = shutil.which("ruby")
    assert ruby is not None, (
        "ruby is required to exercise the OpenDeepWiki plugin check"
    )
    result = subprocess.run(
        [ruby, str(CHECK_SCRIPT), str(PLUGINS_DIRECTORY)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
