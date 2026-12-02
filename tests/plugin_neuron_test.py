"""Behavioral tests for the Neuron plugin's dashboard markers."""

import pathlib
import shutil
import subprocess

import pytest

PLUGINS_DIRECTORY = pathlib.Path(__file__).parent.parent / "plugins"
CHECK_SCRIPT = pathlib.Path(__file__).parent / "plugin_neuron_check.rb"


def testPlugin_whenNeuronLandingOrLookalikes_matchesOnlyTheProductLanding() -> None:
    """The dashboard title and its own web assets identify Neuron."""
    if shutil.which("ruby") is None:
        pytest.skip("ruby not available")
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
