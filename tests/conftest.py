"""Pytest fixture for the whatweb agent."""

import json
import pathlib
import random
from collections.abc import Sequence
from typing import Any

import pytest
from ostorlab.agent import definitions as agent_definitions
from ostorlab.agent.message import message as m
from ostorlab.runtimes import definitions as runtime_definitions
from ostorlab.utils import definitions
from pytest_mock import plugin

from agent import whatweb_agent


@pytest.fixture
def domain_msg() -> m.Message:
    """Creates a dummy message of type v3.asset.domain_name for testing purposes."""
    input_selector = "v3.asset.domain_name"
    input_data = {"name": "ostorlab.co"}
    message = m.Message.from_data(selector=input_selector, data=input_data)
    return message


@pytest.fixture
def domain_msg_with_port_and_schema() -> m.Message:
    """Creates a dummy message of type v3.asset.domain_name.service for testing purposes."""
    input_selector = "v3.asset.domain_name.service"
    input_data = {"name": "ostorlab.co", "port": 80, "schema": "http"}
    message = m.Message.from_data(selector=input_selector, data=input_data)
    return message


@pytest.fixture
def link_msg() -> m.Message:
    """Creates a dummy message of type v3.asset.link for testing purposes."""
    input_selector = "v3.asset.link"
    input_data = {"url": "http://ostorlab.co", "method": "GET"}
    message = m.Message.from_data(selector=input_selector, data=input_data)
    return message


@pytest.fixture
def ip_msg() -> m.Message:
    """Creates a dummy message of type v3.asset.ip for testing purposes."""
    input_selector = "v3.asset.ip"
    input_data = {"host": "192.168.0.76"}
    message = m.Message.from_data(selector=input_selector, data=input_data)
    return message


@pytest.fixture
def ipv6_msg() -> m.Message:
    """Creates a dummy message of type v3.asset.ip for testing purposes."""
    input_selector = "v3.asset.ip.v6"
    input_data = {"host": "2a00:1450:4006:80c::2004", "version": 6}
    message = m.Message.from_data(selector=input_selector, data=input_data)
    return message


@pytest.fixture
def ip_msg_with_port_and_schema() -> m.Message:
    """Creates a dummy message of type v3.asset.ip.v4.port.service for testing purposes."""
    input_selector = "v3.asset.ip.v4.port.service"
    input_data = {"host": "192.168.0.0", "port": 80, "protocol": "http"}
    message = m.Message.from_data(selector=input_selector, data=input_data)
    return message


@pytest.fixture
def ip_msg_with_port_schema_mask() -> m.Message:
    """Creates a dummy message of type v3.asset.ip.v4.port.service for testing purposes."""
    input_selector = "v3.asset.ip.v4.port.service"
    input_data = {
        "host": "192.168.0.0",
        "port": 80,
        "mask": "32",
        "protocol": "http",
        "version": 4,
    }
    message = m.Message.from_data(selector=input_selector, data=input_data)
    return message


@pytest.fixture
def ip_tcp_message() -> m.Message:
    """Creates a dummy message of type v3.asset.ip.v4.port.service for testing purposes."""
    input_selector = "v3.asset.ip.v4.port.service"
    input_data = {
        "host": "192.168.0.0",
        "port": 80,
        "mask": "32",
        "protocol": "tcp",
        "version": 4,
    }
    message = m.Message.from_data(selector=input_selector, data=input_data)
    return message


@pytest.fixture(scope="function")
def whatweb_test_agent(
    agent_persist_mock: dict[str | bytes, str | bytes],
) -> whatweb_agent.AgentWhatWeb:
    """WhatWeb Agent fixture for testing purposes."""
    del agent_persist_mock
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        agent_definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        agent_settings = runtime_definitions.AgentSettings(
            key="whatweb",
            bus_url="NA",
            bus_exchange_topic="NA",
            redis_url="redis://redis",
            healthcheck_port=random.randint(4000, 5000),
            args=[
                definitions.Arg(
                    name="schema", type="string", value=json.dumps("https").encode()
                ),
                definitions.Arg(
                    name="port", type="number", value=json.dumps(443).encode()
                ),
            ],
        )
        return whatweb_agent.AgentWhatWeb(agent_definition, agent_settings)


@pytest.fixture(scope="function")
def whatweb_agent_with_scope_arg(
    agent_persist_mock: dict[str | bytes, str | bytes],
) -> whatweb_agent.AgentWhatWeb:
    """WhatWeb Agent fixture for testing purposes."""
    del agent_persist_mock
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        agent_definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        agent_settings = runtime_definitions.AgentSettings(
            key="whatweb",
            redis_url="redis://redis",
            args=[
                definitions.Arg(
                    name="schema", type="string", value=json.dumps("https").encode()
                ),
                definitions.Arg(
                    name="port", type="number", value=json.dumps(443).encode()
                ),
                definitions.Arg(
                    name="scope_domain_regex",
                    type="string",
                    value=json.dumps(".*ostorlab.co").encode(),
                ),
            ],
        )
        return whatweb_agent.AgentWhatWeb(agent_definition, agent_settings)


@pytest.fixture()
def test_agent() -> whatweb_agent.AgentWhatWeb:
    """WhatWeb Agent fixture for testing purposes."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        agent_definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        agent_settings = runtime_definitions.AgentSettings(
            key="agent/ostorlab/whatweb",
            bus_url="NA",
            bus_exchange_topic="NA",
            redis_url="redis://redis",
            args=[],
            healthcheck_port=random.randint(4000, 5000),
        )
        return whatweb_agent.AgentWhatWeb(agent_definition, agent_settings)


@pytest.fixture()
def scan_message_ipv4_with_mask16() -> m.Message:
    """Creates a message of type v3.asset.ip.v4 to be used by the agent for testing purposes."""
    selector = "v3.asset.ip.v4"
    msg_data = {"host": "192.168.1.17", "mask": "16", "version": 4}
    return m.Message.from_data(selector, data=msg_data)


@pytest.fixture()
def scan_message_ipv6_with_mask64() -> m.Message:
    """Creates a message of type v3.asset.ip.v6 to be used by the agent for testing purposes."""
    selector = "v3.asset.ip.v6"
    msg_data = {
        "host": "2001:db8:3333:4444:5555:6666:7777:8888",
        "mask": "64",
        "version": 6,
    }
    return m.Message.from_data(selector, data=msg_data)


@pytest.fixture()
def scan_message_ipv6_with_mask112() -> m.Message:
    """Creates a message of type v3.asset.ip.v6 to be used by the agent for testing purposes."""
    selector = "v3.asset.ip.v6"
    msg_data = {
        "host": "2001:db8:3333:4444:5555:6666:7777:8888",
        "mask": "112",
        "version": 6,
    }
    return m.Message.from_data(selector, data=msg_data)


@pytest.fixture()
def scan_message_ipv_with_incorrect_version() -> m.Message:
    """Creates a message of type v3.asset.ip with an incorrect version."""
    selector = "v3.asset.ip"
    msg_data = {
        "host": "0.0.0.0",
        "mask": "32",
        "version": 5,
    }
    return m.Message.from_data(selector, data=msg_data)


@pytest.fixture(scope="function")
def whatweb_agent_with_mcp_server(
    agent_persist_mock: dict[str | bytes, str | bytes],
) -> whatweb_agent.AgentWhatWeb:
    """WhatWeb Agent fixture with MCP server enabled for testing purposes."""
    del agent_persist_mock
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        agent_definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        agent_settings = runtime_definitions.AgentSettings(
            key="whatweb",
            bus_url="NA",
            bus_exchange_topic="NA",
            redis_url="redis://redis",
            healthcheck_port=random.randint(4000, 5000),
            args=[
                definitions.Arg(
                    name="should_start_mcp_server",
                    type="boolean",
                    value=json.dumps(True).encode(),
                ),
            ],
        )
        return whatweb_agent.AgentWhatWeb(agent_definition, agent_settings)


# What WhatWeb writes for wordpress.org's archived home page: a file target has no status, HTML5 is blacklisted.
WORDPRESS_WHATWEB_OUTPUT = json.dumps(
    [
        "/tmp/response.http",
        None,
        [
            ["HTML5", [{"regexp": ["<!DOCTYPE html>"], "certainty": 100}]],
            [
                "HTTPServer",
                [{"name": "server string", "string": "nginx", "certainty": 100}],
            ],
            ["WordPress", [{"version": ["6.9"], "certainty": 100}]],
        ],
    ]
)
WORDPRESS_BODY = b'<!DOCTYPE html><html><head><meta name="generator" content="WordPress 6.9" /></head></html>'


def _whatweb_agent(args: Sequence[tuple[str, str, Any]]) -> whatweb_agent.AgentWhatWeb:
    """A WhatWeb agent with the given arguments, as (name, type, value)."""
    with (pathlib.Path(__file__).parent.parent / "ostorlab.yaml").open() as yaml_o:
        agent_definition = agent_definitions.AgentDefinition.from_yaml(yaml_o)
        agent_settings = runtime_definitions.AgentSettings(
            key="whatweb",
            bus_url="NA",
            bus_exchange_topic="NA",
            redis_url="redis://redis",
            healthcheck_port=random.randint(4000, 5000),
            args=[
                definitions.Arg(
                    name=name, type=arg_type, value=json.dumps(value).encode()
                )
                for name, arg_type, value in args
            ],
        )
        return whatweb_agent.AgentWhatWeb(agent_definition, agent_settings)


@pytest.fixture(scope="function")
def passive_whatweb_agent(
    agent_persist_mock: dict[str | bytes, str | bytes],
) -> whatweb_agent.AgentWhatWeb:
    """WhatWeb agent of the AppCards history scan: passive fingerprinting, no vulnerability reported."""
    del agent_persist_mock
    return _whatweb_agent(
        [
            ("passive_fingerprinting", "boolean", True),
            ("report_vulnerabilities", "boolean", False),
        ]
    )


@pytest.fixture(scope="function")
def whatweb_agent_without_vulnerabilities(
    agent_persist_mock: dict[str | bytes, str | bytes],
) -> whatweb_agent.AgentWhatWeb:
    """WhatWeb agent scanning live targets without reporting vulnerabilities."""
    del agent_persist_mock
    return _whatweb_agent(
        [
            ("schema", "string", "https"),
            ("port", "number", 443),
            ("report_vulnerabilities", "boolean", False),
        ]
    )


def archived_page(
    url: str = "https://wordpress.org/", with_response: bool = True
) -> m.Message:
    """A page crawl_history sends for the period since 18 Oct 2026: captured on 19 Nov 2026, or not captured."""
    data: dict[str, Any] = {
        "request": {"method": "GET", "url": url},
        "period_from": "2026-10-18T05:34:47Z",
        "period_to": "2026-11-19T07:53:09Z",
    }
    if with_response is True:
        data["captured_at"] = "2026-11-19T06:01:01Z"
        data["response"] = {
            "url": url,
            "status": 200,
            "status_text": "",
            "headers": [
                {"name": "server", "value": "nginx"},
                {"name": "content-type", "value": "text/html; charset=UTF-8"},
            ],
            "body": WORDPRESS_BODY,
        }
    return m.Message.from_data(selector="v3.capture.request_response", data=data)


class FakeWhatWeb:
    """WhatWeb answering every run with a given output, keeping what it was run on."""

    def __init__(self, output: str) -> None:
        self._output = output
        self._targets: list[str] = []
        self._files: list[bytes] = []
        self._options: list[list[str]] = []

    @property
    def targets(self) -> list[str]:
        """The URL or file each run was given."""
        return list(self._targets)

    @property
    def options(self) -> list[list[str]]:
        """The options after the target of each run."""
        return [list(options) for options in self._options]

    @property
    def files(self) -> list[bytes]:
        """The content of each file a run was given."""
        return list(self._files)

    def run(self, command: Sequence[str], **kwargs: Any) -> None:
        """Writes the output where the command asks, as WhatWeb does."""
        del kwargs
        output_file = command[1].removeprefix("--log-json-verbose=")
        target = command[2]
        self._targets.append(target)
        self._options.append(list(command[3:]))
        if pathlib.Path(target).is_file() is True:
            self._files.append(pathlib.Path(target).read_bytes())
        pathlib.Path(output_file).write_text(self._output + "\n")


@pytest.fixture
def fake_whatweb(mocker: plugin.MockerFixture) -> FakeWhatWeb:
    """WhatWeb finding nginx and WordPress 6.9 on every page it is run on."""
    whatweb = FakeWhatWeb(WORDPRESS_WHATWEB_OUTPUT)
    mocker.patch("subprocess.run", side_effect=whatweb.run)
    return whatweb


@pytest.fixture
def silent_whatweb(mocker: plugin.MockerFixture) -> FakeWhatWeb:
    """WhatWeb finding nothing on every page it is run on."""
    whatweb = FakeWhatWeb(json.dumps(["/tmp/response.http", None, []]))
    mocker.patch("subprocess.run", side_effect=whatweb.run)
    return whatweb
