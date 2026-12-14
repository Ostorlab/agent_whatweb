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
# page or another MCP server's 405. Neither landing carries a release, so
# version extraction is a recorded gap; the companion CVE-2026-115487 rule
# reads the MCP serverInfo itself.
##
Plugin.define do
  name "Google MCP Toolbox"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Google MCP Toolbox for Databases (genai-toolbox) from its default landing greeting or its /mcp streamable-HTTP transport error. The landings carry no release, so version extraction is a gap."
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
