"""HTTP responses received in `v3.capture.request_response` messages, as files WhatWeb reads without any request."""

import http
from collections.abc import Mapping
from collections.abc import Sequence
from typing import Any
from urllib import parse

REQUEST_RESPONSE_SELECTOR = "v3.capture.request_response"
HOME_PAGE_PATHS = ("", "/")
# WhatWeb reads the headers of a response file only when its status line has a reason, like `HTTP/1.1 200 OK`.
UNKNOWN_REASON = "Unknown"
CAPTURE_FIELDS = ("captured_at",)
PERIOD_FIELDS = ("period_from", "period_to")


def is_home_page(url: str) -> bool:
    """Tells whether a URL is the home page of its site.

    Args:
        url: The URL of a request.

    Returns:
        Whether the URL has no path other than `/`.
    """
    try:
        path = parse.urlsplit(url).path
    except ValueError:
        return False
    return path in HOME_PAGE_PATHS


def http_response(response: Mapping[str, Any]) -> bytes:
    """Writes a received response as the HTTP response file WhatWeb reads.

    Args:
        response: The `response` of a `v3.capture.request_response` message.

    Returns:
        The status line, with the standard reason when the response has none, the headers, a blank line and the body.
    """
    status = int(response.get("status", 0))
    reason = str(response.get("status_text", "")).strip()
    if reason == "":
        reason = _standard_reason(status)
    lines = [f"HTTP/1.1 {status} {reason}"]
    lines.extend(
        f"{header.get('name', '')}: {header.get('value', '')}"
        for header in response.get("headers", [])
    )
    head = "\r\n".join(lines).encode("utf-8", "replace")
    return head + b"\r\n\r\n" + _body(response.get("body"))


def copied_fields(data: Mapping[str, Any], names: Sequence[str]) -> dict[str, str]:
    """Copies the fields of a message that are set.

    Args:
        data: The data of a message.
        names: The names of the fields to copy.

    Returns:
        The fields among `names` that the message sets, with their values.
    """
    return {
        name: str(data[name])
        for name in names
        if data.get(name) is not None and str(data[name]) != ""
    }


def _body(body: Any) -> bytes:
    """The body of a received response as bytes; empty when the response has none."""
    if isinstance(body, bytes):
        return body
    if isinstance(body, str):
        return body.encode("utf-8", "replace")
    return b""


def _standard_reason(status: int) -> str:
    """The standard reason of an HTTP status, like `OK` for 200."""
    try:
        return http.HTTPStatus(status).phrase
    except ValueError:
        return UNKNOWN_REASON
