##
# goshs fingerprint for the asset inventory and vulnerable-component
# matching.
#
# goshs (goshs-labs/goshs) serves an HTML directory listing whose <title> is
# the product name, the release and the served path:
#
#   <title>goshs v2.1.9 — /</title>
#
# and whose page carries the goshs-logo element. Requiring both the title and
# the logo keeps a page that merely mentions goshs in prose from matching.
#
# A webroot with a .goshs auth rule answers the landing with a generic
# Filebased Restricted 401, so WhatWeb cannot see the title there; that is a
# recorded gap. The companion CVE-2026-150706 detector performs its own
# in-scan attribution from the goshs realm and does not depend on this plugin.
##
Plugin.define do
  name "goshs"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the goshs directory-listing landing from its product title (which carries the release) and the goshs-logo element."
  website "https://github.com/goshs-labs/goshs"

  matches [
    {
      :search => "body",
      :regexp => /<title[^>]*>\s*goshs\s+v?(\d+(?:\.\d+){1,3})\s*[—-][^<]*<\/title>(?=[\s\S]*goshs-logo)/i,
      :version => /<title[^>]*>\s*goshs\s+v?(\d+(?:\.\d+){1,3})\s*[—-][^<]*<\/title>(?=[\s\S]*goshs-logo)/i,
      :name => "goshs title, release and logo",
    },
  ]
end
