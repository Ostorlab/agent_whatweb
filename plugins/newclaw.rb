##
# NewClaw fingerprint for the asset inventory and vulnerable-component matching.
#
# NewClaw is a local-first personal AI agent whose dashboard is an Express app.
# Its landing chat page carries the product-specific title:
#
#   <title>NewClaw — Chat</title>
#
# The landing carries no release, so version extraction is a recorded gap.
# The companion CVE-2026-96779 rule reads the protected /api/tools route and
# the auth status itself.
##
Plugin.define do
  name "NewClaw"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the NewClaw agent dashboard from its exact landing title. The landing carries no release, so version extraction is a gap."
  website "https://github.com/rovanni/NewClaw"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*NewClaw\s*(?:—|&#8212;|&#x2014;|&mdash;)\s*Chat\s*<\/title>)/mi,
      :name => "NewClaw dashboard title",
    },
  ]
end
