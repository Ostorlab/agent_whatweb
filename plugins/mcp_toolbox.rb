##
# Google MCP Toolbox for Databases (genai-toolbox) fingerprint for the asset
# inventory and vulnerable-component matching.
#
# The server answers its default root with a distinctive greeting, and a GET
# on the MCP streamable-HTTP endpoint answers a 405 whose error text names the
# product:
#
#   GET /     -> 🧰 Hello, World! 🧰
#   GET /mcp  -> {"status":"Method Not Allowed","error":"toolbox does not
#                 support streaming in streamable HTTP transport"}
#
# Requiring either exact marker avoids matching a generic "Hello, World!"
# page or another MCP server's 405.
#
# Reachability: WhatWeb runs at default aggression (one request for the
# scanned URL). The greeting marker therefore fires for a Toolbox root target,
# which is the advertised landing. The transport-error marker only fires when
# the scanned URL is itself the /mcp endpoint (for example a scan of
# http://host:5000/mcp) or when a captured /mcp response is fingerprinted in
# passive mode; a root-target scan never fetches /mcp. A Toolbox deployment
# that serves neither the greeting at the scanned path nor /mcp as the target
# is a fingerprint gap, not a false negative of the rule.
#
# Neither landing carries a release, so version extraction is a recorded gap;
# the companion CVE-2026-115487 rule reads the MCP serverInfo itself.
##
Plugin.define do
  name "Google MCP Toolbox"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Google MCP Toolbox for Databases (genai-toolbox) from its default root greeting, or from its /mcp streamable-HTTP transport error when the scanned URL or a captured response is that endpoint. The landings carry no release, so version extraction is a gap."
  website "https://github.com/googleapis/mcp-toolbox"

  matches [
    {
      :text => "🧰 Hello, World! 🧰",
      :name => "MCP Toolbox default landing greeting",
    },
    {
      :text => "toolbox does not support streaming in streamable HTTP transport",
      :name => "MCP Toolbox streamable HTTP transport error",
    },
  ]
end
