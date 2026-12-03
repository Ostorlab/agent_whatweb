##
# JetBrains TeamCity fingerprint for the asset inventory and vulnerable-
# component matching.
#
# A TeamCity server answers an anonymous request to its root with a product-
# specific `TeamCity-Node-Id` header and, when the request is unauthenticated,
# `WWW-Authenticate: Basic realm="TeamCity"`. The release is rendered in the
# product's own footer markup on the login and maintenance pages:
#
#   <span class="vWord">Version</span> 2026.2.2 (build 239308)
#   <div id="footer2">TeamCity 2026.2.2 (build 239308)</div>
#
# WhatWeb at default aggression reads the landing response only. A normal
# unauthenticated landing is the 401 challenge, which carries the product
# headers but no release, so the version is extracted only when the landing
# response itself is the login/maintenance document. The release visible only
# on `/login.html` is a recorded coverage gap for this agent.
#
# The Asteroid CVE-2026-136858 rule reads the guest REST server metadata and
# its version resource; this plugin performs no extra request.
##
Plugin.define do
  name "JetBrains TeamCity"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies JetBrains TeamCity from its node-id and authentication-realm response headers, and extracts the release from the product's login or maintenance footer when that document is the landing response."
  website "https://www.jetbrains.com/teamcity/"

  matches [
    {
      :search => "headers[teamcity-node-id]",
      :regexp => /\A[0-9A-Za-z_.-]+\z/,
      :name => "TeamCity node id header",
    },
    {
      :search => "headers[www-authenticate]",
      :regexp => /realm="TeamCity"/i,
      :name => "TeamCity authentication realm",
    },
    {
      :search => "body",
      :version => %r{(?:id="footer2">\s*TeamCity\s+|<span class="vWord">(?:TeamCity|Version)</span>\s+)(\d{4}\.\d+(?:\.\d+)?)\b}i,
      :name => "TeamCity footer version",
    },
  ]
end
