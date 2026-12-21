"""Behavioral tests for the Snipe-IT plugin's login-document markers.

The Ruby check script loads the plugin with a minimal DSL stand-in, so the
bootstrap-object and CSS-asset regexes are exercised without starting the
WhatWeb runtime. When ``WHATWEB_BINARY`` is set it also runs the real WhatWeb
runtime over the same fixtures.
"""

import os
import pathlib
import shutil
import subprocess

import pytest

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_snipe_it_check.rb"


def testPlugin_whenSnipeItLoginOrLookalikes_matchesOnlyTheProductMarkers() -> None:
    """Both login markers identify Snipe-IT; partial and lookalike pages do not."""
    if shutil.which("ruby") is None:
        if os.environ.get("CI"):
            pytest.fail("ruby is required in CI for WhatWeb plugin validation")
        pytest.skip("ruby is required for the WhatWeb plugin behavioural test")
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
