"""Unittests for whatweb agent."""

import json
import pathlib
import subprocess
import tempfile
from typing import Any

import pytest
from ostorlab.agent.message import message
from pytest_mock import plugin

from agent import whatweb_agent
from tests import conftest


def testWhatWebAgent_withDomainMsgAndAllChecksEnabled_emitsFingerprints(
    agent_mock: list[message.Message],
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Test the whatweb agent with a given target address. The tests mocks the call to WhatWeb binary
    and validates the parsing and sending the findings to the queue.
    """
    detail = (
        "Found fingerprint `Google-Analytics`, version `Universal`, of type `BACKEND_COMPONENT` in target "
        "`ostorlab.co`"
    )

    mocker.patch("subprocess.run", return_value=None)
    with tempfile.TemporaryFile() as fp:
        mocker.patch("tempfile.NamedTemporaryFile", return_value=fp)
        with open(f"{pathlib.Path(__file__).parent}/output.json", "rb") as op:
            fp.write(op.read())
            fp.seek(0)
            whatweb_test_agent.process(domain_msg)
            assert len(agent_mock) > 0
            assert any(
                fingerprint_msg.data.get("port") == 443
                for fingerprint_msg in agent_mock
            )
            assert any(
                fingerprint_msg.data.get("schema") == "https"
                for fingerprint_msg in agent_mock
            )
            assert any(
                fingerprint_msg.data.get("library_name") == "Google-Analytics"
                for fingerprint_msg in agent_mock
            )
            assert any(
                fingerprint_msg.data.get("library_version") == "Universal"
                for fingerprint_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("title") == "Tech Stack Fingerprint"
                for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("risk_rating") == "INFO" for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("technical_detail") == detail
                for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("security_issue") is True for vuln_msg in agent_mock
            )


def testWhatWebAgent_withLinkMsgAndAllChecksEnabled_emitsFingerprints(
    agent_mock: list[message.Message],
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    link_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Test the whatweb agent with a given target address. The tests mocks the call to WhatWeb binary
    and validates the parsing and sending the findings to the queue.
    The test also ensures the correct compute of the port and schema from the target link.
    """
    detail = (
        "Found fingerprint `Google-Analytics`, version `Universal`, of type `BACKEND_COMPONENT` in target "
        "`ostorlab.co`"
    )

    mocker.patch("subprocess.run", return_value=None)
    with tempfile.TemporaryFile() as fp:
        mocker.patch("tempfile.NamedTemporaryFile", return_value=fp)
        with open(f"{pathlib.Path(__file__).parent}/output.json", "rb") as op:
            fp.write(op.read())
            fp.seek(0)
            whatweb_test_agent.process(link_msg)
            assert len(agent_mock) > 0
            assert any(
                fingerprint_msg.data.get("port") == 80 for fingerprint_msg in agent_mock
            )
            assert any(
                fingerprint_msg.data.get("schema") == "http"
                for fingerprint_msg in agent_mock
            )
            assert any(
                fingerprint_msg.data.get("library_name") == "Google-Analytics"
                for fingerprint_msg in agent_mock
            )
            assert any(
                fingerprint_msg.data.get("library_version") == "Universal"
                for fingerprint_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("title") == "Tech Stack Fingerprint"
                for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("risk_rating") == "INFO" for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("technical_detail") == detail
                for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("security_issue") is True for vuln_msg in agent_mock
            )


def testWhatWebAgent_whenDomainMsgHasPortAndSchema_emitsFingerprints(
    agent_mock: list[message.Message],
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    domain_msg_with_port_and_schema: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Test the whatweb agent with a given target domain, with the port and schema present.
    The tests mocks the call to WhatWeb binary and validates the parsing and sending the findings to the queue.
    """
    detail = (
        "Found fingerprint `Google-Analytics`, version `Universal`, of type `BACKEND_COMPONENT` in target "
        "`ostorlab.co`"
    )

    mocker.patch("subprocess.run", return_value=None)
    with tempfile.TemporaryFile() as fp:
        mocker.patch("tempfile.NamedTemporaryFile", return_value=fp)
        with open(f"{pathlib.Path(__file__).parent}/output.json", "rb") as op:
            fp.write(op.read())
            fp.seek(0)
            whatweb_test_agent.process(domain_msg_with_port_and_schema)
            assert len(agent_mock) > 0
            assert any(
                fingerprint_msg.data.get("port") == 80 for fingerprint_msg in agent_mock
            )
            assert any(
                fingerprint_msg.data.get("schema") == "http"
                for fingerprint_msg in agent_mock
            )
            assert any(
                fingerprint_msg.data.get("library_name") == "Google-Analytics"
                for fingerprint_msg in agent_mock
            )
            assert any(
                fingerprint_msg.data.get("library_version") == "Universal"
                for fingerprint_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("title") == "Tech Stack Fingerprint"
                for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("risk_rating") == "INFO" for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("technical_detail") == detail
                for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("security_issue") is True for vuln_msg in agent_mock
            )


def testWhatWebAgent_withIpMsgAndAllChecksEnabled_emitsFingerprints(
    agent_mock: list[message.Message],
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    ip_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Test the whatweb agent with a given target address. The tests mocks the call to WhatWeb binary
    and validates the parsing and sending the findings to the queue.
    """
    detail = (
        "Found fingerprint `lighttpd`, version `1.4.28`, of type `BACKEND_COMPONENT` in target "
        "`192.168.0.76`"
    )

    mocker.patch("subprocess.run", return_value=None)
    with tempfile.TemporaryFile() as fp:
        mocker.patch("tempfile.NamedTemporaryFile", return_value=fp)
        with open(f"{pathlib.Path(__file__).parent}/ip_output.json", "rb") as op:
            fp.write(op.read())
            fp.seek(0)
            whatweb_test_agent.process(ip_msg)
            assert len(agent_mock) > 0
            assert any(
                fingerprint_msg.data.get("port") == 443
                for fingerprint_msg in agent_mock
            )
            assert any(
                fingerprint_msg.data.get("host") == "192.168.0.76"
                for fingerprint_msg in agent_mock
            )
            assert any(
                fingerprint_msg.data.get("library_name") == "lighttpd/1.4.28"
                for fingerprint_msg in agent_mock
            )
            assert any(
                fingerprint_msg.data.get("library_version") == "1.4.28"
                for fingerprint_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("title") == "Tech Stack Fingerprint"
                for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("risk_rating") == "INFO" for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("technical_detail") == detail
                for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("security_issue") is True for vuln_msg in agent_mock
            )


def testWhatWebAgent_withIpv6MsgAndAllChecksEnabled_emitsFingerprints(
    agent_mock: list[message.Message],
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    ipv6_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Test the whatweb agent with a given target IPv6 address. The tests mocks the call to WhatWeb binary
    and validates the parsing and sending the findings to the queue.
    """
    detail = (
        "Found fingerprint `lighttpd`, version `1.4.28`, of type `BACKEND_COMPONENT` in target "
        "`2a00:1450:4006:80c::2004`"
    )

    mocker.patch("subprocess.run", return_value=None)
    with tempfile.TemporaryFile() as fp:
        mocker.patch("tempfile.NamedTemporaryFile", return_value=fp)
        with open(f"{pathlib.Path(__file__).parent}/ip_output.json", "rb") as op:
            fp.write(op.read())
            fp.seek(0)
            whatweb_test_agent.process(ipv6_msg)
            assert len(agent_mock) > 0
            assert any(
                fingerprint_msg.data.get("port") == 443
                for fingerprint_msg in agent_mock
            )
            assert any(
                fingerprint_msg.data.get("host") == "2a00:1450:4006:80c::2004"
                for fingerprint_msg in agent_mock
            )
            assert any(
                fingerprint_msg.data.get("library_name") == "lighttpd/1.4.28"
                for fingerprint_msg in agent_mock
            )
            assert any(
                fingerprint_msg.data.get("library_version") == "1.4.28"
                for fingerprint_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("title") == "Tech Stack Fingerprint"
                for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("risk_rating") == "INFO" for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("technical_detail") == detail
                for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("security_issue") is True for vuln_msg in agent_mock
            )


def testWhatWebAgent_whenIpMsgHasPortAndSchema_emitsFingerprints(
    agent_mock: list[message.Message],
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    ip_msg_with_port_and_schema: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Test the whatweb agent with a given target address, with the port and protocol present in the message.
    The tests mocks the call to WhatWeb binary  and validates the parsing and sending the findings to the queue.
    """
    detail = (
        "Found fingerprint `lighttpd`, version `1.4.28`, of type `BACKEND_COMPONENT` in target "
        "`192.168.0.0`"
    )

    mocker.patch("subprocess.run", return_value=None)
    with tempfile.TemporaryFile() as fp:
        mocker.patch("tempfile.NamedTemporaryFile", return_value=fp)
        with open(f"{pathlib.Path(__file__).parent}/ip_output.json", "rb") as op:
            fp.write(op.read())
            fp.seek(0)
            whatweb_test_agent.process(ip_msg_with_port_and_schema)
            assert len(agent_mock) > 0
            assert any(
                fingerprint_msg.data.get("port") == 80 for fingerprint_msg in agent_mock
            )
            assert any(
                fingerprint_msg.data.get("host") == "192.168.0.0"
                for fingerprint_msg in agent_mock
            )
            assert any(
                fingerprint_msg.data.get("library_name") == "lighttpd/1.4.28"
                for fingerprint_msg in agent_mock
            )
            assert any(
                fingerprint_msg.data.get("library_version") == "1.4.28"
                for fingerprint_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("title") == "Tech Stack Fingerprint"
                for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("risk_rating") == "INFO" for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("technical_detail") == detail
                for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("security_issue") is True for vuln_msg in agent_mock
            )


def testAgentWhatWeb_whenAssetAlreadyScaned_doNothing(
    agent_mock: list[message.Message],
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Ensure whatweb agent does not process the same message multiple times."""
    mocker.patch("subprocess.run", return_value=None)
    with tempfile.TemporaryFile() as fp:
        mocker.patch("tempfile.NamedTemporaryFile", return_value=fp)
        with open(f"{pathlib.Path(__file__).parent}/output.json", "rb") as op:
            fp.write(op.read())
            fp.seek(0)
            whatweb_test_agent.process(domain_msg)
            count_first = len(agent_mock)
            whatweb_test_agent.process(domain_msg)
            count_second = len(agent_mock)
            assert count_second - count_first == 0


def testWhatWebAgent_whenIpMsgHasPortAndSchemaAndMask_emitsFingerprints(
    agent_mock: list[message.Message],
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    ip_msg_with_port_schema_mask: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Test the whatweb agent with a given target address, with the port and protocol present in the message.
    The tests mocks the call to WhatWeb binary  and validates the parsing and sending the findings to the queue.
    """
    detail = (
        "Found fingerprint `lighttpd`, version `1.4.28`, of type `BACKEND_COMPONENT` in target "
        "`192.168.0.0`"
    )

    mocker.patch("subprocess.run", return_value=None)
    with tempfile.TemporaryFile() as fp:
        mocker.patch("tempfile.NamedTemporaryFile", return_value=fp)
        with open(f"{pathlib.Path(__file__).parent}/ip_output.json", "rb") as op:
            fp.write(op.read())
            fp.seek(0)
            whatweb_test_agent.process(ip_msg_with_port_schema_mask)
            # 18 fingerprints, a library and a vulnerability message each: the 8 that were the redirect targets, cookie
            # names and header values of non-technology plugins (Meta-Refresh-Redirect, HttpOnly, X-UA-Compatible,
            # Content-Language) are no longer emitted.
            assert len(agent_mock) == 36
            assert any(
                fingerprint_msg.data.get("port") == 80 for fingerprint_msg in agent_mock
            )
            assert any(
                fingerprint_msg.data.get("host") == "192.168.0.0"
                for fingerprint_msg in agent_mock
            )
            assert any(
                fingerprint_msg.data.get("library_name") == "lighttpd/1.4.28"
                for fingerprint_msg in agent_mock
            )
            assert any(
                fingerprint_msg.data.get("library_version") == "1.4.28"
                for fingerprint_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("title") == "Tech Stack Fingerprint"
                for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("risk_rating") == "INFO" for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("technical_detail") == detail
                for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("security_issue") is True for vuln_msg in agent_mock
            )
        mocker.patch("tempfile.NamedTemporaryFile", return_value=fp)
        with open(f"{pathlib.Path(__file__).parent}/ip_output.json", "rb") as op:
            whatweb_test_agent.process(ip_msg_with_port_schema_mask)
            assert len(agent_mock) == 36


def testWhatWebAgent_whenWhatWebReturnsError_ContinueProcessing(
    agent_mock: list[message.Message],
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    ip_msg_with_port_schema_mask: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Test the whatweb agent with a given target address, with the port and protocol present in the message.
    The tests mocks the call to WhatWeb binary and handles the case where whatweb returns an error.
    """

    subprocess_mocker = mocker.patch("subprocess.run")
    subprocess_mocker.side_effect = subprocess.CalledProcessError(
        returncode=1, cmd="cmd"
    )
    with tempfile.TemporaryFile() as fp:
        mocker.patch("tempfile.NamedTemporaryFile", return_value=fp)
        with open(f"{pathlib.Path(__file__).parent}/ip_output.json", "rb") as op:
            fp.write(op.read())
            fp.seek(0)
            whatweb_test_agent.process(ip_msg_with_port_schema_mask)
            assert len(agent_mock) == 0
        mocker.patch("tempfile.NamedTemporaryFile", return_value=fp)
        with open(f"{pathlib.Path(__file__).parent}/ip_output.json", "rb") as op:
            whatweb_test_agent.process(ip_msg_with_port_schema_mask)
            assert len(agent_mock) == 0


def testWhatWebAgent_withIpMsgAndAllChecksEnabled_emitsFingerprintsWithlocation(
    agent_mock: list[message.Message],
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    ip_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Test the whatweb agent with a given target address. The tests mocks the call to WhatWeb binary
    and validates the parsing and sending the findings to the queue.
    """
    subprocess_mock = mocker.patch("subprocess.run", return_value=None)
    with tempfile.TemporaryFile() as fp:
        mocker.patch("tempfile.NamedTemporaryFile", return_value=fp)
        with open(f"{pathlib.Path(__file__).parent}/ip_output.json", "rb") as op:
            fp.write(op.read())
            fp.seek(0)

            whatweb_test_agent.process(ip_msg)

            assert len(agent_mock) > 0
            fp_location = {
                "ipv4": {"host": "192.168.0.76", "mask": "32", "version": 4},
                "metadata": [{"value": "443", "type": "PORT"}],
            }
            assert any(
                fingerprint.data.get("vulnerability_location") == fp_location
                for fingerprint in agent_mock
            )
            assert (
                subprocess_mock.mock_calls[0].args[0][2] == "https://192.168.0.76:443"
            )


def testWhatWebAgent_withDomainMsgAndAllChecksEnabled_emitsFingerprintsWithlocation(
    agent_mock: list[message.Message],
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Test the whatweb agent with a given target address. The tests mocks the call to WhatWeb binary
    and validates the parsing and sending the findings to the queue.
    """
    subprocess_mock = mocker.patch("subprocess.run", return_value=None)
    with tempfile.TemporaryFile() as fp:
        mocker.patch("tempfile.NamedTemporaryFile", return_value=fp)
        with open(f"{pathlib.Path(__file__).parent}/ip_output.json", "rb") as op:
            fp.write(op.read())
            fp.seek(0)

            whatweb_test_agent.process(domain_msg)

            assert len(agent_mock) > 0
            fp_location = {
                "domain_name": {
                    "name": "ostorlab.co",
                },
                "metadata": [{"value": "443", "type": "PORT"}],
            }
            assert any(
                fingerprint.data.get("vulnerability_location") == fp_location
                for fingerprint in agent_mock
            )
            assert subprocess_mock.mock_calls[0].args[0][2] == "https://ostorlab.co:443"


def testWhatWebAgent_withDomainScopeArgAndLinkMessageInScope_emitsFingerprints(
    agent_mock: list[message.Message],
    whatweb_agent_with_scope_arg: whatweb_agent.AgentWhatWeb,
    link_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Ensure the domain scope argument is enforced, and urls in the scope should be scanned."""
    detail = (
        "Found fingerprint `Google-Analytics`, version `Universal`, of type `BACKEND_COMPONENT` in target "
        "`ostorlab.co`"
    )
    mocker.patch("subprocess.run", return_value=None)
    with tempfile.TemporaryFile() as fp:
        mocker.patch("tempfile.NamedTemporaryFile", return_value=fp)
        with open(f"{pathlib.Path(__file__).parent}/output.json", "rb") as op:
            fp.write(op.read())
            fp.seek(0)

            whatweb_agent_with_scope_arg.process(link_msg)

            assert len(agent_mock) > 0
            assert any(
                fingerprint_msg.data.get("schema") == "http"
                for fingerprint_msg in agent_mock
            )
            assert any(
                fingerprint_msg.data.get("library_name") == "Google-Analytics"
                for fingerprint_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("technical_detail") == detail
                for vuln_msg in agent_mock
            )


def testWhatWebAgent_withDomainScopeArgAndLinkMessageNotInScope_targetShouldNotBeScanned(
    agent_mock: list[message.Message],
    whatweb_agent_with_scope_arg: whatweb_agent.AgentWhatWeb,
    mocker: plugin.MockerFixture,
) -> None:
    """Ensure the domain scope argument is enforced, and urls not in the scope should not be scanned."""
    input_selector = "v3.asset.link"
    input_data = {"url": "http://support.google.co", "method": "GET"}
    link_msg = message.Message.from_data(selector=input_selector, data=input_data)

    mocker.patch("subprocess.run", return_value=None)
    with tempfile.TemporaryFile() as fp:
        mocker.patch("tempfile.NamedTemporaryFile", return_value=fp)
        with open(f"{pathlib.Path(__file__).parent}/output.json", "rb") as op:
            fp.write(op.read())
            fp.seek(0)

            whatweb_agent_with_scope_arg.process(link_msg)

            assert len(agent_mock) == 0


def testWhatWebAgent_withUnsupportedSchema_targetShouldNotBeScanned(
    agent_mock: list[message.Message],
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    mocker: plugin.MockerFixture,
) -> None:
    """Ensure when the schema is not supported, the target should not be scanned."""
    # prepare
    input_selector = "v3.asset.link"
    input_data = {"url": "mailto://me@google.com", "method": "GET"}
    link_msg = message.Message.from_data(selector=input_selector, data=input_data)
    subprocess_mock = mocker.patch("subprocess.run", return_value=None)

    # act
    whatweb_test_agent.process(link_msg)

    # assert
    assert len(agent_mock) == 0
    assert subprocess_mock.call_count == 0


def testWhatWebAgent_whenIPv4AssetDoesNotReachCIDRLimit_doesNotRaiseValueError(
    test_agent: whatweb_agent.AgentWhatWeb,
    mocker: plugin.MockerFixture,
    scan_message_ipv4_with_mask16: message.Message,
) -> None:
    """Test the CIDR Limit in case IPV4 and the Limit is not reached."""
    mocker.patch(
        "ostorlab.agent.mixins.agent_persist_mixin.AgentPersistMixin.add_ip_network",
        return_value=False,
    )

    test_agent.process(scan_message_ipv4_with_mask16)


def testWhatWebAgent_whenIPv6AssetReachCIDRLimit_raiseValueError(
    test_agent: whatweb_agent.AgentWhatWeb,
    scan_message_ipv6_with_mask64: message.Message,
) -> None:
    """Test the CIDR Limit in case IPV6 and the Limit is reached."""
    with pytest.raises(ValueError, match="Subnet mask below 112 is not supported."):
        test_agent.process(scan_message_ipv6_with_mask64)


def testWhatWebAgent_whenIPv6AssetDoesNotReachCIDRLimit_doesNotRaiseValueError(
    test_agent: whatweb_agent.AgentWhatWeb,
    mocker: plugin.MockerFixture,
    scan_message_ipv6_with_mask112: message.Message,
) -> None:
    """Test the CIDR Limit in case IPV6 and the Limit is not reached."""
    mocker.patch(
        "ostorlab.agent.mixins.agent_persist_mixin.AgentPersistMixin.add_ip_network",
        return_value=False,
    )

    test_agent.process(scan_message_ipv6_with_mask112)


def testWhatWebAgent_whenIPAssetHasIncorrectVersion_raiseValueError(
    test_agent: whatweb_agent.AgentWhatWeb,
    scan_message_ipv_with_incorrect_version: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Test the CIDR Limit in case IP has incorrect version."""
    mocker.patch.object(test_agent, "_should_target_be_processed", return_value=True)

    def mock_prepare_ip_targets(m: message.Message) -> list[Any]:
        version = m.data.get("version")
        if version not in (4, 6):
            raise ValueError(f"Incorrect ip version {version}.")
        return []

    mocker.patch.object(
        test_agent, "_prepare_ip_targets", side_effect=mock_prepare_ip_targets
    )

    with pytest.raises(ValueError, match="Incorrect ip version 5."):
        test_agent.process(scan_message_ipv_with_incorrect_version)


def testWhatWebAgent_whenSchemeIsNotHTTP_defaultToNoScheme(
    agent_mock: list[message.Message],
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    ip_tcp_message: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    run_mock = mocker.patch("subprocess.run", return_value=None)
    with tempfile.TemporaryFile() as fp:
        mocker.patch("tempfile.NamedTemporaryFile", return_value=fp)
        with open(f"{pathlib.Path(__file__).parent}/ip_output.json", "rb") as op:
            fp.write(op.read())
            fp.seek(0)
            whatweb_test_agent.process(ip_tcp_message)

            assert run_mock.call_count == 1
            call_args = run_mock.call_args[0][0]
            assert call_args[0] == "./whatweb"
            assert call_args[1].startswith("--log-json-verbose=")
            assert call_args[2] == "192.168.0.0:80"


def testWhatWebAgent_withIPv4AndMaskButNoVersion_shouldHandleVersionCorrectly(
    agent_mock: list[message.Message],
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    mocker: plugin.MockerFixture,
) -> None:
    """Ensure when receiving an IPv4 address with mask but no version specified,
    the agent handles it correctly by inferring the version."""
    input_selector = "v3.asset.ip.v4"
    input_data = {"host": "80.121.155.176", "mask": "29"}
    ip_msg = message.Message.from_data(selector=input_selector, data=input_data)

    subprocess_mock = mocker.patch(
        "subprocess.run",
        return_value=mocker.Mock(stdout=b'{"target":"test","results":[]}'),
    )

    mock_temp_file = mocker.Mock()
    mock_temp_file.read.return_value = b'{"target":"test","results":[]}'
    mock_temp_file.name = "mock_file"
    mock_tempfile = mocker.patch("tempfile.NamedTemporaryFile")
    mock_tempfile.return_value.__enter__.return_value = mock_temp_file

    whatweb_test_agent.process(ip_msg)

    assert (
        subprocess_mock.call_count == 6
    )  # Should have scanned 6 IPs in the /29 network

    expected_ips = [
        "80.121.155.177",
        "80.121.155.178",
        "80.121.155.179",
        "80.121.155.180",
        "80.121.155.181",
        "80.121.155.182",
    ]

    calls = subprocess_mock.call_args_list
    assert len(calls) == len(expected_ips)

    for call, expected_ip in zip(calls, expected_ips):
        args, _kwargs = call
        command = args[0]
        assert any(expected_ip in arg for arg in command), (
            f"Expected IP {expected_ip} not found in command {command}"
        )


def testWhatWebAgent_whenInvalidIPAddressIsProvided_raisesValueError(
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    mocker: plugin.MockerFixture,
) -> None:
    """Test that a ValueError is raised when an invalid IP address is provided."""
    input_selector = "v3.asset.ip.v4"
    input_data = {"host": "invalid_ip", "mask": "24"}
    ip_msg = message.Message.from_data(selector=input_selector, data=input_data)

    with pytest.raises(ValueError, match="Invalid IP address: invalid_ip"):
        whatweb_test_agent.process(ip_msg)


def testWhatWebAgent_withSAPNetWeaverDetection_emitsFingerprints(
    agent_mock: list[message.Message],
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Test the whatweb agent with a target that has SAP NetWeaver server.
    The test mocks the call to WhatWeb binary and validates the parsing and
    emission of SAP NetWeaver fingerprint findings.
    """
    detail = (
        "Found fingerprint `SAP NetWeaver`, version `7.45`, of type `BACKEND_COMPONENT` in target "
        "`ostorlab.co`"
    )
    mocker.patch("subprocess.run", return_value=None)
    with tempfile.TemporaryFile() as fp:
        mocker.patch("tempfile.NamedTemporaryFile", return_value=fp)
        with open(f"{pathlib.Path(__file__).parent}/sap_output.json", "rb") as op:
            fp.write(op.read())
            fp.seek(0)

            whatweb_test_agent.process(domain_msg)

            assert len(agent_mock) > 0
            assert any(
                fingerprint_msg.data.get("library_name") == "SAP NetWeaver"
                for fingerprint_msg in agent_mock
            )
            assert any(
                fingerprint_msg.data.get("library_version") == "7.45"
                for fingerprint_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("title") == "Tech Stack Fingerprint"
                for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("risk_rating") == "INFO" for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("technical_detail") == detail
                for vuln_msg in agent_mock
            )


def testWhatWebAgent_withCiscoBroadWorksDetection_emitsFingerprints(
    agent_mock: list[message.Message],
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Test the whatweb agent with a target that has Cisco BroadWorks server.
    The test mocks the call to WhatWeb binary and validates the parsing and
    emission of Cisco BroadWorks fingerprint findings.
    """
    detail = (
        "Found fingerprint `Cisco BroadWorks`, version `22.0`, of type `BACKEND_COMPONENT` in target "
        "`ostorlab.co`"
    )

    mocker.patch("subprocess.run", return_value=None)
    with tempfile.TemporaryFile() as fp:
        mocker.patch("tempfile.NamedTemporaryFile", return_value=fp)
        with open(
            f"{pathlib.Path(__file__).parent}/broadworks_output.json", "rb"
        ) as op:
            fp.write(op.read())
            fp.seek(0)

            whatweb_test_agent.process(domain_msg)

            assert len(agent_mock) > 0
            assert any(
                fingerprint_msg.data.get("library_name") == "Cisco BroadWorks"
                for fingerprint_msg in agent_mock
            )
            assert any(
                fingerprint_msg.data.get("library_version") == "22.0"
                for fingerprint_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("title") == "Tech Stack Fingerprint"
                for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("risk_rating") == "INFO" for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("technical_detail") == detail
                for vuln_msg in agent_mock
            )


def testWhatWebAgent_withICTBroadcastDetection_emitsFingerprintWithoutVersion(
    agent_mock: list[message.Message],
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Test that a regexp/name-only WhatWeb match emits a versionless fingerprint."""
    detail = (
        "Found fingerprint `ICTBroadcast` of type `BACKEND_COMPONENT` in target "
        "`ostorlab.co`"
    )

    mocker.patch("subprocess.run", return_value=None)
    with tempfile.TemporaryFile() as fp:
        mocker.patch("tempfile.NamedTemporaryFile", return_value=fp)
        with open(
            f"{pathlib.Path(__file__).parent}/ictbroadcast_output.json", "rb"
        ) as op:
            fp.write(op.read())
            fp.seek(0)

            whatweb_test_agent.process(domain_msg)

            assert len(agent_mock) > 0
            ictbroadcast_messages = [
                fingerprint_msg
                for fingerprint_msg in agent_mock
                if fingerprint_msg.data.get("library_name") == "ICTBroadcast"
            ]
            assert len(ictbroadcast_messages) == 1
            assert ictbroadcast_messages[0].data.get("library_version") is None
            assert any(
                vuln_msg.data.get("title") == "Tech Stack Fingerprint"
                for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("risk_rating") == "INFO" for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("technical_detail") == detail
                for vuln_msg in agent_mock
            )


def testWhatWebAgent_withLinkMsgDetectsPlex_emitsPlexFingerprints(
    agent_mock: list[message.Message],
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    link_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Test the whatweb agent detection of Plex Media Server via link message.
    The tests mocks the call to WhatWeb binary and validates the parsing
    and sending the Plex fingerprint findings to the queue with correct port/schema extraction.
    """
    detail = "Found fingerprint `Plex Media Server` of type `BACKEND_COMPONENT` in target `ostorlab.co`"

    mocker.patch("subprocess.run", return_value=None)
    with tempfile.TemporaryFile() as fp:
        mocker.patch("tempfile.NamedTemporaryFile", return_value=fp)
        with open(f"{pathlib.Path(__file__).parent}/plex_output.json", "rb") as op:
            fp.write(op.read())
            fp.seek(0)

            whatweb_test_agent.process(link_msg)

            assert len(agent_mock) > 0
            assert any(
                fingerprint_msg.data.get("port") == 80 for fingerprint_msg in agent_mock
            )
            assert any(
                fingerprint_msg.data.get("schema") == "http"
                for fingerprint_msg in agent_mock
            )
            assert any(
                fingerprint_msg.data.get("library_name") == "Plex Media Server"
                for fingerprint_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("title") == "Tech Stack Fingerprint"
                for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("risk_rating") == "INFO" for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("technical_detail") == detail
                for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("security_issue") is True for vuln_msg in agent_mock
            )


def testWhatWebAgent_whenMCPServerDisabled_startDoesNothing(
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    mocker: plugin.MockerFixture,
) -> None:
    """Test that start method does nothing when MCP server is disabled."""
    mcp_run_mock = mocker.patch("agent.mcp_server.mcp_runner.MCPRunner.run")

    whatweb_test_agent.start()

    assert mcp_run_mock.call_count == 0


def testWhatWebAgent_whenMCPServerEnabled_startsServerAndSkipsProcessing(
    whatweb_agent_with_mcp_server: whatweb_agent.AgentWhatWeb,
    agent_mock: list[message.Message],
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Test that when MCP server is enabled, start method starts server and process returns None."""
    mcp_run_mock = mocker.patch("agent.mcp_server.mcp_runner.MCPRunner.run")

    whatweb_agent_with_mcp_server.start()

    assert mcp_run_mock.call_count == 1
    whatweb_agent_with_mcp_server.process(domain_msg)
    assert len(agent_mock) == 0


@pytest.mark.parametrize(
    ("selector", "data"),
    [
        ("v3.asset.link", {"url": "https://example.com", "method": "GET"}),
        ("v3.asset.link", {"url": "https://www.example.com/", "method": "GET"}),
        ("v3.asset.domain_name", {"name": "example.com"}),
        ("v3.asset.domain_name", {"name": "portal.example.org"}),
        ("v3.asset.domain_name", {"name": "app.test"}),
    ],
)
def testWhatWebAgent_whenTargetIsPlaceholderDomain_skipsScanning(
    agent_mock: list[message.Message],
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    mocker: plugin.MockerFixture,
    selector: str,
    data: dict[str, Any],
) -> None:
    """A reserved documentation/placeholder target is not scanned or reported."""
    input_msg = message.Message.from_data(selector=selector, data=data)
    subprocess_mock = mocker.patch("subprocess.run", return_value=None)

    whatweb_test_agent.process(input_msg)

    assert agent_mock == []
    assert subprocess_mock.call_count == 0


def testWhatWebAgent_whenPassiveAndPlaceholderDomainReceived_skipsFingerprinting(
    agent_mock: list[message.Message],
    passive_whatweb_agent: whatweb_agent.AgentWhatWeb,
    fake_whatweb: conftest.FakeWhatWeb,
) -> None:
    """A received home page for a reserved placeholder host is not fingerprinted."""
    passive_whatweb_agent.process(conftest.archived_page("https://example.com/"))

    assert fake_whatweb.targets == []
    assert agent_mock == []


def testWhatWebAgent_whenUrlHasTrailingColon_shouldNotFail(
    agent_mock: list[message.Message],
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    mocker: plugin.MockerFixture,
) -> None:
    """Test that the agent handles URLs with trailing colons without crashing."""
    input_selector = "v3.asset.link"
    input_data = {"url": "http://ostorlab.co:", "method": "GET"}
    link_msg = message.Message.from_data(selector=input_selector, data=input_data)

    mocker.patch("subprocess.run", return_value=None)
    with tempfile.TemporaryFile() as fp:
        mocker.patch("tempfile.NamedTemporaryFile", return_value=fp)
        with open(f"{pathlib.Path(__file__).parent}/output.json", "rb") as op:
            fp.write(op.read())
            fp.seek(0)

            whatweb_test_agent.process(link_msg)

            assert len(agent_mock) > 0
            assert any(msg.data.get("name") == "ostorlab.co" for msg in agent_mock)


def testWhatWebAgent_whenUrlHasInvalidPort_shouldNotFail(
    agent_mock: list[message.Message],
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    mocker: plugin.MockerFixture,
) -> None:
    """Test that the agent handles URLs with invalid ports without crashing."""
    input_selector = "v3.asset.link"
    input_data = {"url": "http://ostorlab.co:abc", "method": "GET"}
    link_msg = message.Message.from_data(selector=input_selector, data=input_data)

    mocker.patch("subprocess.run", return_value=None)
    with tempfile.TemporaryFile() as fp:
        mocker.patch("tempfile.NamedTemporaryFile", return_value=fp)
        with open(f"{pathlib.Path(__file__).parent}/output.json", "rb") as op:
            fp.write(op.read())
            fp.seek(0)

            whatweb_test_agent.process(link_msg)

            assert len(agent_mock) > 0
            assert any(msg.data.get("name") == "ostorlab.co" for msg in agent_mock)


def testWhatWebAgent_whenWhatWebTimesOut_logsErrorAndContinues(
    agent_mock: list[message.Message],
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A WhatWeb run that never ends is stopped after the timeout, logged, and the agent moves on."""
    run_mock = mocker.patch(
        "subprocess.run",
        side_effect=subprocess.TimeoutExpired(cmd="whatweb", timeout=300),
    )

    whatweb_test_agent.process(domain_msg)

    assert run_mock.call_args.kwargs["timeout"] == 300
    assert len(agent_mock) == 0
    assert (
        "WhatWeb scan of `https://ostorlab.co:443` was stopped: 300 seconds were not enough to finish it. "
        "The likely cause is a plugin regex that backtracks badly on this page, or a very large page."
        in caplog.text
    )
    assert "with `./whatweb <url>` in the agent image." in caplog.text


def testWhatWebAgent_whenPassiveAndHomePageReceived_shouldFingerprintTheResponseFileAndDateTheLibraries(
    agent_mock: list[message.Message],
    passive_whatweb_agent: whatweb_agent.AgentWhatWeb,
    fake_whatweb: conftest.FakeWhatWeb,
) -> None:
    passive_whatweb_agent.process(conftest.archived_page())

    assert len(fake_whatweb.targets) == 1
    assert fake_whatweb.targets[0].startswith("http") is False
    assert fake_whatweb.files == [
        b"HTTP/1.1 200 OK\r\nserver: nginx\r\ncontent-type: text/html; charset=UTF-8\r\n\r\n"
        + conftest.WORDPRESS_BODY
    ]
    assert [(msg.selector, msg.data.get("library_name")) for msg in agent_mock] == [
        ("v3.fingerprint.domain_name.service.library", "nginx"),
        ("v3.fingerprint.domain_name.service.library", "WordPress"),
    ]
    nginx, wordpress = (msg.data for msg in agent_mock)
    assert (nginx["name"], nginx["schema"], nginx["port"]) == (
        "wordpress.org",
        "https",
        443,
    )
    assert wordpress["library_version"] == "6.9"
    assert nginx["captured_at"] == wordpress["captured_at"] == "2026-11-19T06:01:01Z"
    assert "period_to" not in nginx
    assert (wordpress["period_from"], wordpress["period_to"]) == (
        "2026-10-18T05:34:47Z",
        "2026-11-19T07:53:09Z",
    )


def testWhatWebAgent_whenPassiveAndHomePageReceived_shouldNotFollowRedirects(
    agent_mock: list[message.Message],
    passive_whatweb_agent: whatweb_agent.AgentWhatWeb,
    fake_whatweb: conftest.FakeWhatWeb,
) -> None:
    del agent_mock
    passive_whatweb_agent.process(conftest.archived_page())

    assert fake_whatweb.options == [["--follow-redirect=never"]]


def testWhatWebAgent_whenPassiveAndNothingFound_shouldEmitTheSiteWithTheCaptureAndPeriod(
    agent_mock: list[message.Message],
    passive_whatweb_agent: whatweb_agent.AgentWhatWeb,
    silent_whatweb: conftest.FakeWhatWeb,
) -> None:
    passive_whatweb_agent.process(conftest.archived_page())

    assert len(silent_whatweb.targets) == 1
    assert [msg.data for msg in agent_mock] == [
        {
            "name": "wordpress.org",
            "schema": "https",
            "port": 443,
            "captured_at": "2026-11-19T06:01:01Z",
            "period_from": "2026-10-18T05:34:47Z",
            "period_to": "2026-11-19T07:53:09Z",
        }
    ]


def testWhatWebAgent_whenPassiveAndThePageHasNoResponse_shouldEmitThePeriodWithoutRunningWhatWeb(
    agent_mock: list[message.Message],
    passive_whatweb_agent: whatweb_agent.AgentWhatWeb,
    fake_whatweb: conftest.FakeWhatWeb,
) -> None:
    passive_whatweb_agent.process(conftest.archived_page(with_response=False))

    assert fake_whatweb.targets == []
    assert [msg.data for msg in agent_mock] == [
        {
            "name": "wordpress.org",
            "schema": "https",
            "port": 443,
            "period_from": "2026-10-18T05:34:47Z",
            "period_to": "2026-11-19T07:53:09Z",
        }
    ]


def testWhatWebAgent_whenPassiveAndRobotsTxtReceived_shouldSkipIt(
    agent_mock: list[message.Message],
    passive_whatweb_agent: whatweb_agent.AgentWhatWeb,
    fake_whatweb: conftest.FakeWhatWeb,
) -> None:
    passive_whatweb_agent.process(
        conftest.archived_page("https://wordpress.org/robots.txt")
    )

    assert fake_whatweb.targets == []
    assert agent_mock == []


def testWhatWebAgent_whenPassiveAndDomainReceived_shouldSendNoRequest(
    agent_mock: list[message.Message],
    passive_whatweb_agent: whatweb_agent.AgentWhatWeb,
    domain_msg: message.Message,
    fake_whatweb: conftest.FakeWhatWeb,
) -> None:
    passive_whatweb_agent.process(domain_msg)

    assert fake_whatweb.targets == []
    assert agent_mock == []


def testWhatWebAgent_whenPassiveAndWhatWebTimesOut_shouldEmitNothing(
    agent_mock: list[message.Message],
    passive_whatweb_agent: whatweb_agent.AgentWhatWeb,
    mocker: plugin.MockerFixture,
) -> None:
    mocker.patch(
        "subprocess.run",
        side_effect=subprocess.TimeoutExpired(cmd="whatweb", timeout=300),
    )

    passive_whatweb_agent.process(conftest.archived_page())

    assert agent_mock == []


def testWhatWebAgent_whenReportVulnerabilitiesIsFalse_shouldEmitTheLibrariesOnly(
    agent_mock: list[message.Message],
    whatweb_agent_without_vulnerabilities: whatweb_agent.AgentWhatWeb,
    domain_msg: message.Message,
    fake_whatweb: conftest.FakeWhatWeb,
) -> None:
    whatweb_agent_without_vulnerabilities.process(domain_msg)

    assert fake_whatweb.targets == ["https://ostorlab.co:443"]
    assert [msg.selector for msg in agent_mock] == [
        "v3.fingerprint.domain_name.service.library",
        "v3.fingerprint.domain_name.service.library",
    ]


def testWhatWebAgent_withEleSyncDetection_emitsFingerprintWithoutVersion(
    agent_mock: list[message.Message],
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """A regexp/name-only EleSync match emits a versionless fingerprint."""
    detail = (
        "Found fingerprint `EleSync` of type `BACKEND_COMPONENT` in target "
        "`ostorlab.co`"
    )

    mocker.patch("subprocess.run", return_value=None)
    with tempfile.TemporaryFile() as fp:
        mocker.patch("tempfile.NamedTemporaryFile", return_value=fp)
        with open(f"{pathlib.Path(__file__).parent}/elesync_output.json", "rb") as op:
            fp.write(op.read())
            fp.seek(0)

            whatweb_test_agent.process(domain_msg)

            elesync_messages = [
                fingerprint_msg
                for fingerprint_msg in agent_mock
                if fingerprint_msg.data.get("library_name") == "EleSync"
            ]
            assert len(elesync_messages) == 1
            assert elesync_messages[0].data.get("library_version") is None
            assert any(
                vuln_msg.data.get("title") == "Tech Stack Fingerprint"
                for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("risk_rating") == "INFO" for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("technical_detail") == detail
                for vuln_msg in agent_mock
            )


def testWhatWebAgent_withPapercutSmtpDetection_emitsFingerprintWithoutVersion(
    agent_mock: list[message.Message],
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """A regexp/name-only Papercut-SMTP match emits a versionless fingerprint."""
    detail = (
        "Found fingerprint `Papercut-SMTP` of type `BACKEND_COMPONENT` in target "
        "`ostorlab.co`"
    )

    mocker.patch("subprocess.run", return_value=None)
    with tempfile.TemporaryFile() as fp:
        mocker.patch("tempfile.NamedTemporaryFile", return_value=fp)
        with open(
            f"{pathlib.Path(__file__).parent}/papercut_smtp_output.json", "rb"
        ) as op:
            fp.write(op.read())
            fp.seek(0)

            whatweb_test_agent.process(domain_msg)

            papercut_messages = [
                fingerprint_msg
                for fingerprint_msg in agent_mock
                if fingerprint_msg.data.get("library_name") == "Papercut-SMTP"
            ]
            assert len(papercut_messages) == 1
            assert papercut_messages[0].data.get("library_version") is None
            assert any(
                vuln_msg.data.get("title") == "Tech Stack Fingerprint"
                for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("risk_rating") == "INFO" for vuln_msg in agent_mock
            )
            assert any(
                vuln_msg.data.get("technical_detail") == detail
                for vuln_msg in agent_mock
            )


def testWhatWebAgent_whenHttpOnlyAndMetaRefreshRedirectAreReported_emitsNoFingerprint(
    agent_mock: list[message.Message],
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """facebook.com: HttpOnly reports the cookie names as a list of lists, Meta-Refresh-Redirect the redirect target.
    Neither is a technology, and no other plugin finds one on this page.
    """
    output = (pathlib.Path(__file__).parent / "facebook_output.json").read_text()
    whatweb = conftest.FakeWhatWeb(output.rstrip("\n"))
    mocker.patch("subprocess.run", side_effect=whatweb.run)

    whatweb_test_agent.process(domain_msg)

    assert agent_mock == []


def testWhatWebAgent_whenTechnologiesAreNextToNonTechnologyPlugins_emitsOnlyTheTechnologies(
    agent_mock: list[message.Message],
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """jquery.com: X-UA-Compatible and PoweredBy report lists of matched values next to the real technologies."""
    output = (pathlib.Path(__file__).parent / "jquery_output.json").read_text()
    whatweb = conftest.FakeWhatWeb(output.rstrip("\n"))
    mocker.patch("subprocess.run", side_effect=whatweb.run)

    whatweb_test_agent.process(domain_msg)

    assert [
        (
            fingerprint_msg.data["library_name"],
            fingerprint_msg.data.get("library_version"),
            fingerprint_msg.data["library_type"],
        )
        for fingerprint_msg in agent_mock
        if fingerprint_msg.selector == "v3.fingerprint.domain_name.service.library"
    ] == [
        ("cloudflare", None, "BACKEND_COMPONENT"),
        ("JQuery", "4.1.0", "JAVASCRIPT_LIBRARY"),
        ("PHP", "8.4.29", "BACKEND_COMPONENT"),
        ("WordPress", "7.1", "BACKEND_COMPONENT"),
        ("PHP/8.4.29", None, "BACKEND_COMPONENT"),
    ]


@pytest.mark.parametrize(
    "string_value",
    [["2014"], [["2014"]], {"year": "2014"}, True, 2014, None, "", "   "],
)
def testWhatWebAgent_whenStringIsNotANonEmptyStr_emitsThePluginNameWithItsVersion(
    agent_mock: list[message.Message],
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
    string_value: Any,
) -> None:
    """Magento reports the copyright year as a list: the detection stays, named after the plugin, not after the list."""
    output = json.dumps(
        [
            "https://ostorlab.co:443",
            200,
            [
                [
                    "Magento",
                    [
                        {"name": "Copyright footer", "string": string_value},
                        {"version": ["1.9.4"]},
                    ],
                ]
            ],
        ]
    )
    whatweb = conftest.FakeWhatWeb(output)
    mocker.patch("subprocess.run", side_effect=whatweb.run)

    whatweb_test_agent.process(domain_msg)

    assert [
        (fingerprint_msg.data["library_name"], fingerprint_msg.data["library_version"])
        for fingerprint_msg in agent_mock
        if fingerprint_msg.selector == "v3.fingerprint.domain_name.service.library"
    ] == [("Magento", "1.9.4")]


def testWhatWebAgent_whenAListStringFollowsAPlainString_keepsThePlainStringAsName(
    agent_mock: list[message.Message],
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """A match holding a list must not override the name an earlier match of the same plugin gave."""
    output = json.dumps(
        [
            "https://ostorlab.co:443",
            200,
            [["HTTPServer", [{"string": "nginx"}, {"string": [["lang"]]}]]],
        ]
    )
    whatweb = conftest.FakeWhatWeb(output)
    mocker.patch("subprocess.run", side_effect=whatweb.run)

    whatweb_test_agent.process(domain_msg)

    assert [
        fingerprint_msg.data["library_name"]
        for fingerprint_msg in agent_mock
        if fingerprint_msg.selector == "v3.fingerprint.domain_name.service.library"
    ] == ["nginx"]


def testWhatWebAgent_whenStringHasSurroundingWhitespace_emitsTheTrimmedNameWithItsType(
    agent_mock: list[message.Message],
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """The name is the validated, trimmed string, so the type lookup finds jQuery."""
    output = json.dumps(
        ["https://ostorlab.co:443", 200, [["JQueryLib", [{"string": " JQuery "}]]]]
    )
    whatweb = conftest.FakeWhatWeb(output)
    mocker.patch("subprocess.run", side_effect=whatweb.run)

    whatweb_test_agent.process(domain_msg)

    assert [
        (fingerprint_msg.data["library_name"], fingerprint_msg.data["library_type"])
        for fingerprint_msg in agent_mock
        if fingerprint_msg.selector == "v3.fingerprint.domain_name.service.library"
    ] == [("JQuery", "JAVASCRIPT_LIBRARY")]


def testWhatWebAgent_whenPluginDataIsNotAListOfMappings_emitsThePluginName(
    agent_mock: list[message.Message],
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """A malformed plugin entry must not stop the parsing of the output."""
    output = json.dumps(["https://ostorlab.co:443", 200, [["nginx", "notalist"]]])
    whatweb = conftest.FakeWhatWeb(output)
    mocker.patch("subprocess.run", side_effect=whatweb.run)

    whatweb_test_agent.process(domain_msg)

    assert [
        fingerprint_msg.data["library_name"]
        for fingerprint_msg in agent_mock
        if fingerprint_msg.selector == "v3.fingerprint.domain_name.service.library"
    ] == ["nginx"]


def testWhatWebAgent_whenSeveralPlainStrings_usesTheLastOneAsName(
    agent_mock: list[message.Message],
    whatweb_test_agent: whatweb_agent.AgentWhatWeb,
    domain_msg: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """The technology is named after the last plain `string` of the plugin, as before."""
    output = json.dumps(
        [
            "https://ostorlab.co:443",
            200,
            [["HTTPServer", [{"string": "nginx"}, {"string": "Apache"}]]],
        ]
    )
    whatweb = conftest.FakeWhatWeb(output)
    mocker.patch("subprocess.run", side_effect=whatweb.run)

    whatweb_test_agent.process(domain_msg)

    assert [
        fingerprint_msg.data["library_name"]
        for fingerprint_msg in agent_mock
        if fingerprint_msg.selector == "v3.fingerprint.domain_name.service.library"
    ] == ["Apache"]
