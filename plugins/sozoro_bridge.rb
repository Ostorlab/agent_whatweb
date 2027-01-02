##
# Sozoro Bridge fingerprint for the asset inventory and vulnerable-component
# matching.
#
# Sozoro Bridge (npm packages `sozoro-bridge` and `@ccpocket/bridge`) is the
# self-hosted WebSocket and HTTP bridge for the Sozoro mobile Agentic
# Development Environment. Its root path answers a bare 404 `Not Found` when
# unauthenticated, and the page at `/` carries no product name. Every HTTP
# response, including that 404, sets the product's CORS file-transfer headers
# with the custom expose pair `X-File-SHA256, X-Received-Bytes` and the allow
# headers list ending in `Range, Authorization`:
#
#   Access-Control-Allow-Headers: Content-Type, Content-Length, Range, Authorization
#   Access-Control-Expose-Headers: Accept-Ranges, Content-Length, Content-Range,
#                                  X-File-SHA256, X-Received-Bytes
#
# Those two custom header names together are shipped by the Bridge and do not
# appear on a generic Node/Express 404; the allow-headers list is supporting
# context. `Access-Control-Expose-Headers` is an unordered set, so the two
# names are matched with order-independent lookaheads rather than as an
# adjacent pair: a proxy that sorts or inserts names between them still
# matches, while a page carrying only one custom name does not. The public `/health` and `/version` documents that name the service
# and release are on separate paths, which default-aggression WhatWeb does not
# fetch, so the release is a recorded version-extraction gap; the companion
# CVE-2026-163955 Asteroid rule reads `/health` and `/version` itself.
##
Plugin.define do
  name "Sozoro Bridge"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Sozoro Bridge, the self-hosted Sozoro mobile ADE server, from the custom X-File-SHA256 and X-Received-Bytes pair in the Access-Control-Expose-Headers list its HTTP listener sends on every response, including the bare root 404. The release is only served by /version, so version extraction is a gap."
  website "https://github.com/K9i-0/sozoro"

  matches [
    {
      :search => "headers[access-control-expose-headers]",
      :regexp => /(?=.*(?:^|,)\s*X-File-SHA256\s*(?:,|$))(?=.*(?:^|,)\s*X-Received-Bytes\s*(?:,|$))/i,
      :name => "Sozoro Bridge file transfer CORS expose headers",
    },
  ]
end
