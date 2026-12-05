##
# WuKongIM fingerprint for the asset inventory and vulnerable-component
# matching.
#
# WuKongIM's manager HTTP server is enabled by default on port 5300. Its root
# is protected, so WhatWeb at default aggression sees a 401 JSON document with
# the product's exact "Authorization header is required" error and the
# wkhttp CORS header list ending in "appid, noncestr, sign, timestamp". Those
# markers are shipped by the server and do not appear together on a generic
# 401 page. The manager landing at /web/ carries the 悟空IM console, but
# WhatWeb does not fetch that path at default aggression; the release is only
# exposed by the protected /varz document, so version extraction is a gap.
##
Plugin.define do
  name "WuKongIM"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies WuKongIM, a self-hosted instant messaging server, from its manager 401 response: the exact 'Authorization header is required' JSON error and the wkhttp CORS header list ending in 'appid, noncestr, sign, timestamp'. The manager landing and the release are on protected or non-default paths, so version extraction is a gap."
  website "https://github.com/WuKongIM/WuKongIM"

  matches [
    {
      :search => "headers[access-control-allow-headers]",
      :regexp => /(?:^|,)\s*appid\s*,\s*noncestr\s*,\s*sign\s*,\s*timestamp\s*(?:,|$)/i,
      :name => "WuKongIM manager CORS header list",
    },
    {
      :search => "body",
      :regexp => /"error"\s*:\s*"Authorization header is required"/,
      :name => "WuKongIM manager authentication error",
    },
  ]
end
