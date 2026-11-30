"""Unittests for the HTTP response files of received responses."""

import pytest

from agent import received_responses


def testHttpResponse_whenTheStatusHasNoReason_shouldWriteTheStandardReason() -> None:
    response = {
        "status": 200,
        "status_text": "",
        "headers": [{"name": "server", "value": "nginx"}],
        "body": b"<html></html>",
    }

    raw = received_responses.http_response(response)

    assert raw == b"HTTP/1.1 200 OK\r\nserver: nginx\r\n\r\n<html></html>"


def testHttpResponse_whenTheStatusHasAReason_shouldKeepIt() -> None:
    raw = received_responses.http_response({"status": 302, "status_text": "Moved"})

    assert raw == b"HTTP/1.1 302 Moved\r\n\r\n"


def testHttpResponse_whenTheStatusIsNotStandard_shouldWriteUnknown() -> None:
    raw = received_responses.http_response({"status": 599, "body": "text"})

    assert raw == b"HTTP/1.1 599 Unknown\r\n\r\ntext"


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://wordpress.org/", True),
        ("https://wordpress.org", True),
        ("https://wordpress.org/robots.txt", False),
        ("https://[::1", False),
    ],
)
def testIsHomePage_whenUrlsVary_shouldOnlyAcceptTheRootPath(
    url: str, expected: bool
) -> None:
    assert received_responses.is_home_page(url) is expected


def testCopiedFields_whenSomeFieldsAreUnsetOrEmpty_shouldCopyOnlyTheSetOnes() -> None:
    data = {"captured_at": "2026-11-19T06:01:01Z", "period_from": "", "other": "x"}

    fields = received_responses.copied_fields(
        data, ("captured_at", "period_from", "period_to")
    )

    assert fields == {"captured_at": "2026-11-19T06:01:01Z"}
