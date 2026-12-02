##
# blocky fingerprint for the asset inventory and vulnerable-component matching.
#
# blocky is a DNS proxy and ad-blocker written in Go. Its HTTP listener serves a
# small product landing page built from `web/index.html`:
#
#   <title>blocky</title>
#   <h1>blocky</h1>
#   ...
#   <p><span class="small">Version v0.35.0   Build time 20260905-163954</span></p>
#   ...
#   Blocky is free and open source, built in spare time
#
# The exact title, heading and footer are shipped by the project's own landing
# template; the release is rendered into the same page at build time. The
# Asteroid CVE-2026-139893 rule reads the same landing, then requests the pprof
# index and the legacy-text goroutine dump; this plugin performs no extra
# request and does not fetch `/debug/`.
#
# WhatWeb precompiles the :version regexp as the match regexp, so that single
# expression must both identify the product and capture the release. The
# identity match is kept separate so a landing without a rendered release is
# still fingerprinted.
##
Plugin.define do
  name "blocky"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies blocky, the open-source DNS proxy and ad-blocker, from its exact landing title, heading and project footer. Extracts the release when the landing advertises it."
  website "https://github.com/0xERR0R/blocky"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*blocky\s*<\/title>)(?=.*<h1[^>]*>\s*blocky\s*<\/h1>)(?=.*Blocky is free and open source)/mi,
      :name => "blocky landing title, heading and footer",
    },
    {
      :search => "body",
      :version => /\A(?=.*<title[^>]*>\s*blocky\s*<\/title>)(?=.*<h1[^>]*>\s*blocky\s*<\/h1>)(?=.*Blocky is free and open source)[\s\S]*?Version\s+v?([0-9]+(?:\.[0-9]+)+)/mi,
      :name => "blocky landing release",
    },
  ]
end
