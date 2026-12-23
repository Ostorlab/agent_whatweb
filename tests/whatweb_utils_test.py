"""Unit tests for whatweb_utils module."""

import json
import subprocess
from typing import Any

import pytest
from pytest_mock import plugin

from agent import whatweb_utils


def testParseWhatWebOutput_whenEmptyBytes_returnsEmptyList() -> None:
    """Test parse_whatweb_output handles empty input."""
    result = whatweb_utils.parse_whatweb_output(b"")

    assert result == []


def testParseWhatWebOutput_whenInvalidJSON_returnsEmptyList() -> None:
    """Test parse_whatweb_output handles invalid JSON."""
    result = whatweb_utils.parse_whatweb_output(b"not valid json")

    assert result == []


def testParseWhatWebOutput_whenShortList_skipsEntry() -> None:
    """Test parse_whatweb_output skips malformed entries."""
    test_output = b'["http://test.com",200]'

    result = whatweb_utils.parse_whatweb_output(test_output)

    assert result == []


def testParseWhatWebOutput_whenPluginEntryTooShort_skipsPlugin() -> None:
    """Test parse_whatweb_output skips malformed plugin entries."""
    test_output = b'["http://test.com",200,[["OnlyName"]]]'

    result = whatweb_utils.parse_whatweb_output(test_output)

    assert result == []


def testParseWhatWebOutput_whenPluginNameNotString_skipsPlugin() -> None:
    """Test parse_whatweb_output skips non-string plugin names."""
    test_output = b'["http://test.com",200,[[123,[{"version":"1.0"}]]]]'

    result = whatweb_utils.parse_whatweb_output(test_output)

    assert result == []


def testParseWhatWebOutput_whenPluginDataNotList_skipsPlugin() -> None:
    """Test parse_whatweb_output handles non-list plugin entries."""
    test_output = b'["http://test.com",200,["NotAList"]]'

    result = whatweb_utils.parse_whatweb_output(test_output)

    assert result == []


def testParseWhatWebOutput_whenVersionIsString_convertsToString() -> None:
    """Test parse_whatweb_output handles non-list version."""
    test_output = b'["http://test.com",200,[["nginx",[{"version":123}]]]]'

    result = whatweb_utils.parse_whatweb_output(test_output)

    assert len(result) == 1
    assert result[0]["version"] == "123"


def testParseWhatWebOutput_whenNoVersionData_returnsNoneVersion() -> None:
    """Test parse_whatweb_output handles missing version."""
    test_output = b'["http://test.com",200,[["nginx",[{"other":"data"}]]]]'

    result = whatweb_utils.parse_whatweb_output(test_output)

    assert len(result) == 1
    assert result[0]["name"] == "nginx"
    assert result[0]["version"] is None


def testParseWhatWebOutput_whenMultipleLines_parsesAll() -> None:
    """Test parse_whatweb_output handles multiple JSON lines."""
    test_output = (
        b'["http://test1.com",200,[["nginx",[{"version":"1.0"}]]]]\n'
        b'["http://test2.com",200,[["apache",[{"version":"2.0"}]]]]'
    )

    result = whatweb_utils.parse_whatweb_output(test_output)

    assert len(result) == 2
    assert result[0]["name"] == "nginx"
    assert result[1]["name"] == "apache"


def testParseWhatWebOutput_whenEmptyPluginData_stillAddsEntry() -> None:
    """Test parse_whatweb_output handles plugins with empty metadata."""
    test_output = b'["http://test.com",200,[["nginx",[]]]]'

    result = whatweb_utils.parse_whatweb_output(test_output)

    assert len(result) == 1
    assert result[0]["name"] == "nginx"
    assert result[0]["version"] is None


def testParseWhatWebOutput_whenOnlyStringInMetadata_usesAsName() -> None:
    """Test parse_whatweb_output uses string field as name."""
    test_output = (
        b'["http://test.com",200,[["HTTPServer",[{"string":"CustomServer"}]]]]'
    )

    result = whatweb_utils.parse_whatweb_output(test_output)

    assert len(result) == 1
    assert result[0]["name"] == "CustomServer"


def testParseWhatWebOutput_whenVersionAndString_usesBoth() -> None:
    """Test parse_whatweb_output uses both version and string."""
    test_output = (
        b'["http://test.com",200,[["HTTPServer",'
        b'[{"string":"nginx","version":"1.18.0"}]]]]'
    )

    result = whatweb_utils.parse_whatweb_output(test_output)

    assert len(result) == 1
    assert result[0]["name"] == "nginx"
    assert result[0]["version"] == "1.18.0"


def testParseWhatWebOutput_whenHttpOnlyStringIsAListOfLists_skipsPlugin() -> None:
    """Test parse_whatweb_output does not report the cookie names HttpOnly matched as a technology."""
    test_output = (
        b'["https://www.facebook.com:443",200,'
        b'[["HttpOnly",[{"string":[["fr"],["sb"]],"certainty":100}]]]]'
    )

    result = whatweb_utils.parse_whatweb_output(test_output)

    assert result == []


def testParseWhatWebOutput_whenMetaRefreshRedirectReportsATarget_skipsPlugin() -> None:
    """Test parse_whatweb_output does not report the redirect target Meta-Refresh-Redirect matched."""
    test_output = (
        b'["https://www.facebook.com:443",200,'
        b'[["Meta-Refresh-Redirect",[{"string":"/?_fb_noscript=1","certainty":100}]]]]'
    )

    result = whatweb_utils.parse_whatweb_output(test_output)

    assert result == []


@pytest.mark.parametrize(
    "string_value",
    [["2014"], [["2014"]], {"year": "2014"}, True, 2014, None, "", "   "],
)
def testParseWhatWebOutput_whenStringIsNotANonEmptyStr_keepsPluginNameAndVersion(
    string_value: Any,
) -> None:
    """Test parse_whatweb_output names the technology after its plugin, not after a list, a dict or an empty value."""
    test_output = json.dumps(
        [
            "http://test.com",
            200,
            [["Magento", [{"string": string_value}, {"version": ["1.9.4"]}]]],
        ]
    ).encode()

    result = whatweb_utils.parse_whatweb_output(test_output)

    assert result == [
        {"name": "Magento", "version": "1.9.4", "type": "BACKEND_COMPONENT"}
    ]


def testParseWhatWebOutput_whenAListStringFollowsAPlainString_keepsThePlainString() -> (
    None
):
    """Test parse_whatweb_output keeps the name of an earlier match when a later one holds a list."""
    test_output = (
        b'["http://test.com",200,'
        b'[["HTTPServer",[{"string":"nginx"},{"string":[["lang"]]}]]]]'
    )

    result = whatweb_utils.parse_whatweb_output(test_output)

    assert result == [{"name": "nginx", "version": None, "type": "BACKEND_COMPONENT"}]


def testResolveLibraryName_whenStringHasSurroundingWhitespace_returnsTheTrimmedString() -> (
    None
):
    """Test resolve_library_name stores the name it validated, so the type lookup finds the technology."""
    matches = [{"string": " JQuery\n"}]

    library_name = whatweb_utils.resolve_library_name("JQuery-Plugin", matches)

    assert library_name == "JQuery"


def testParseWhatWebOutput_whenStringHasSurroundingWhitespace_looksUpTheTypeOfTheTrimmedName() -> (
    None
):
    """Test parse_whatweb_output maps a padded jQuery name to its fingerprint type."""
    test_output = b'["http://test.com",200,[["JQueryLib",[{"string":" JQuery "}]]]]'

    result = whatweb_utils.parse_whatweb_output(test_output)

    assert result == [{"name": "JQuery", "version": None, "type": "JAVASCRIPT_LIBRARY"}]


@pytest.mark.parametrize("matches", ["notalist", ["notamapping", 3, None, ["string"]]])
def testResolveLibraryName_whenMatchesAreNotMappings_returnsThePluginName(
    matches: Any,
) -> None:
    """Test resolve_library_name does not raise on entries that are not mappings, as `"string" in entry` did not."""
    library_name = whatweb_utils.resolve_library_name("nginx", matches)

    assert library_name == "nginx"


def testParseWhatWebOutput_whenPluginDataIsNotAListOfMappings_keepsThePluginName() -> (
    None
):
    """Test parse_whatweb_output still reports the plugin when its data is malformed."""
    test_output = b'["http://test.com",200,[["nginx","notalist"]]]'

    result = whatweb_utils.parse_whatweb_output(test_output)

    assert result == [{"name": "nginx", "version": None, "type": "BACKEND_COMPONENT"}]


def testResolveLibraryName_whenSeveralPlainStrings_returnsTheLastOne() -> None:
    """Test resolve_library_name keeps the name the last matching `string` gave, as before."""
    matches = [{"string": "nginx"}, {"string": ["lang"]}, {"string": "Apache"}]

    library_name = whatweb_utils.resolve_library_name("HTTPServer", matches)

    assert library_name == "Apache"


def testParseWhatWebOutput_whenSeveralPlainStrings_usesTheLastOneAsName() -> None:
    """Test parse_whatweb_output names the technology after the last plain `string` of the plugin."""
    test_output = (
        b'["http://test.com",200,'
        b'[["HTTPServer",[{"string":"nginx"},{"string":"Apache"}]]]]'
    )

    result = whatweb_utils.parse_whatweb_output(test_output)

    assert result == [{"name": "Apache", "version": None, "type": "BACKEND_COMPONENT"}]


def testParseWhatWebOutput_whenScanResultNotList_skipsResult() -> None:
    """Test parse_whatweb_output skips non-list scan results."""
    test_output = b'{"not": "a list"}'

    result = whatweb_utils.parse_whatweb_output(test_output)

    assert result == []


def testParseWhatWebOutput_whenMultipleMetadataEntries_parsesAll() -> None:
    """Test parse_whatweb_output handles multiple metadata entries."""
    test_output = (
        b'["http://test.com",200,[["nginx",'
        b'[{"version":"1.0"},{"other":"data"},{"version":"2.0"}]]]]'
    )

    result = whatweb_utils.parse_whatweb_output(test_output)

    assert len(result) == 2
    assert result[0]["version"] == "1.0"
    assert result[1]["version"] == "2.0"


@pytest.mark.parametrize(
    "hostname",
    [
        "example.com",
        "EXAMPLE.COM",
        "example.com.",
        "www.example.com",
        "sub.example.net",
        "example.org",
        "portal.example.org",
        "example",
        "app.test",
        "foo.invalid",
        "localhost",
        "app.localhost",
    ],
)
def testIsReservedPlaceholderDomain_whenReservedName_returnsTrue(
    hostname: str,
) -> None:
    assert whatweb_utils.is_reserved_placeholder_domain(hostname) is True


@pytest.mark.parametrize(
    "hostname",
    [
        "ostorlab.co",
        "example.co",
        "notexample.com",
        "myexample.org",
        "example.com.evil.com",
        "example.com.br",
        "testing.com",
        "invalid.com",
        "localhost.com",
        "192.0.2.1",
        "",
    ],
)
def testIsReservedPlaceholderDomain_whenOrdinaryName_returnsFalse(
    hostname: str,
) -> None:
    assert whatweb_utils.is_reserved_placeholder_domain(hostname) is False


def testRunWhatWebScan_whenFileDoesNotExist_doesNotCallUnlink(
    mocker: plugin.MockerFixture,
) -> None:
    """Test run_whatweb_scan skips unlink when file doesn't exist."""
    mocker.patch("subprocess.run")
    mock_temp = mocker.patch("tempfile.NamedTemporaryFile")
    mock_temp.return_value.__enter__.return_value.name = "/tmp/test"
    mocker.patch("builtins.open", mocker.mock_open(read_data=b"test"))
    mocker.patch("os.path.exists", return_value=False)
    mock_unlink = mocker.patch("os.unlink")

    result = whatweb_utils.run_whatweb_scan("https://example.com")

    assert result == b"test"
    assert mock_unlink.call_count == 0


def testRunWhatWebScan_whenSubprocessFails_cleansUpFile(
    mocker: plugin.MockerFixture,
) -> None:
    """Test run_whatweb_scan cleans up file even when subprocess fails."""
    mocker.patch("subprocess.run", side_effect=subprocess.CalledProcessError(1, "cmd"))
    mock_temp = mocker.patch("tempfile.NamedTemporaryFile")
    mock_temp.return_value.__enter__.return_value.name = "/tmp/test"
    mocker.patch("os.path.exists", return_value=True)
    mock_unlink = mocker.patch("os.unlink")

    with pytest.raises(subprocess.CalledProcessError):
        whatweb_utils.run_whatweb_scan("https://example.com")

    assert mock_unlink.call_count == 1


def testRunWhatWebScan_whenWhatWebTimesOut_logsErrorRaisesAndCleansUpFile(
    mocker: plugin.MockerFixture,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The MCP tool's WhatWeb run is stopped after the timeout, logged, and the error reaches the caller."""
    run_mock = mocker.patch(
        "subprocess.run",
        side_effect=subprocess.TimeoutExpired(cmd="whatweb", timeout=300),
    )
    mock_temp = mocker.patch("tempfile.NamedTemporaryFile")
    mock_temp.return_value.__enter__.return_value.name = "/tmp/test"
    mocker.patch("os.path.exists", return_value=True)
    mock_unlink = mocker.patch("os.unlink")

    with pytest.raises(subprocess.TimeoutExpired):
        whatweb_utils.run_whatweb_scan("https://example.com")

    assert run_mock.call_args.kwargs["timeout"] == 300
    assert mock_unlink.call_count == 1
    assert (
        "WhatWeb scan of `https://example.com` was stopped: 300 seconds were not enough to finish it. "
        "The likely cause is a plugin regex that backtracks badly on this page, or a very large page."
        in caplog.text
    )
