"""Shared definitions and constants for WhatWeb agent and tools."""

WHATWEB_PATH = "./whatweb"
WHATWEB_DIRECTORY = "/WhatWeb"
WHATWEB_SCAN_TIMEOUT_SECONDS = 300
WHATWEB_SCAN_TIMEOUT_MESSAGE = (
    "WhatWeb scan of `%s` was stopped: %d seconds were not enough to finish it. The likely cause is a plugin "
    "regex that backtracks badly on this page, or a very large page. rReproduce it with `./whatweb <url>` in the agent image."
)

BLACKLISTED_PLUGINS = [
    "X-Frame-Options",
    "RedirectLocation",
    "Cookies",
    "Access-Control-Allow-Methods",
    "Content-Security-Policy",
    "X-Forwarded-For",
    "Via-Proxy",
    "Allow",
    "Strict-Transport-Security",
    "X-XSS-Protection",
    "x-pingback",
    "UncommonHeaders",
    "HTML5",
    "Script",
    "Title",
    "Email",
    "Meta-Author",
    "Frame",
    "PasswordField",
    "MetaGenerator",
    "Object",
    "Country",
    "IP",
    # Cookie flags, redirects and headers: they describe the response, the plugin name is not a technology.
    "HttpOnly",
    "Meta-Refresh-Redirect",
    "Content-Language",
    "X-UA-Compatible",
    "WWW-Authenticate",
    "Proxy-Authenticate",
    "Warning",
    "X-Cache",
    "X-Backend",
    "X-Host",
    "x-machine",
    "x-hacker",
    # Page markup and files that describe the page, in the same way as the `Meta-Author` and `Object` plugins above.
    "MetaPoweredBy",
    "PoweredBy",
    "Meta-Geo",
    "Applet",
    "robots_txt",
    "crossdomain_xml",
]

DEFAULT_FINGERPRINT_TYPE = "BACKEND_COMPONENT"

FINGERPRINT_TYPE_MAP: dict[str, str] = {"jquery": "JAVASCRIPT_LIBRARY"}

SCHEME_TO_PORT: dict[str, int] = {"http": 80, "https": 443}

IPV4_CIDR_LIMIT = 16
IPV6_CIDR_LIMIT = 112

DOMAIN_NAME_LIB_SELECTOR = "v3.fingerprint.domain_name.service.library"
IP_V4_LIB_SELECTOR = "v3.fingerprint.ip.v4.service.library"
IP_V6_LIB_SELECTOR = "v3.fingerprint.ip.v6.service.library"
