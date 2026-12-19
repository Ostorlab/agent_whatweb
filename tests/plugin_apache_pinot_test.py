"""Behavioral tests for the Apache Pinot plugin's product markers.

The Ruby check loads the plugin with a minimal DSL stand-in, so the landing and
header regexes are exercised without starting the WhatWeb runtime. When
WHATWEB_BINARY is set it also runs the landing fixtures through WhatWeb.
"""

import pathlib
import shutil
import subprocess

import pytest

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_apache_pinot_check.rb"


def testPlugin_whenApachePinotController_matchesOnlyTheProductMarkers() -> None:
    """The Controller landing and headers identify Pinot; lookalikes do not."""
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
