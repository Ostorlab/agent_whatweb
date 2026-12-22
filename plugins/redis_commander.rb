##
# Redis Commander fingerprint for the asset inventory and
# vulnerable-component matching.
#
# Redis Commander (joeferner/redis-commander) serves its single-page
# application at the mount root. The shipped document carries both
#
#   <meta name="redis-commander-url-prefix" content="" />
#   <title>Redis Commander</title>
#
# Requiring both the product-specific meta name and the title avoids matching
# a documentation page that only mentions the product. The landing carries no
# release; the release is in the public /api/v3/openapi.json
# (info.version), which WhatWeb cannot reach at its default aggression, so
# version extraction is a recorded gap and the companion CVE rule reads that
# document itself.
##
prefix_marker = /<meta\b(?=[^>]*\bname=(?:"redis-commander-url-prefix"|'redis-commander-url-prefix'))[^>]*>/i
title_marker = /<title[^>]*>\s*Redis\s+Commander\s*<\/title>/i
landing_pair = /(?:#{prefix_marker.source}[\s\S]{0,4096}#{title_marker.source}|#{title_marker.source}[\s\S]{0,4096}#{prefix_marker.source})/i

Plugin.define do
  name "Redis Commander"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the Redis Commander web UI from its landing document: the redis-commander-url-prefix meta name together with the Redis Commander title. The landing carries no release, so version extraction is a gap and the companion CVE rule reads the public /api/v3/openapi.json itself."
  website "https://github.com/joeferner/redis-commander"

  matches [
    {
      :search => "body",
      :regexp => landing_pair,
      :name => "Redis Commander url-prefix meta and title",
    },
  ]
end
