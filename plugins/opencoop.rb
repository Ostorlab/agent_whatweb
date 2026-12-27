# WhatWeb plugin for OpenCOOP, the opencode team-collaboration plugin.
#
# OpenCOOP serves its single-page shell from `/ui/`, and `/` redirects there.
# The shell carries the exact `OpenCOOP - Team Collaboration` title, the
# `Initializing OpenCOOP` loading marker and a version badge whose text is the
# package release (for example `v1.15.0`). WhatWeb ORs the entries of `matches`,
# so the title and the loading marker are combined into one `:regexp` to require
# both; a page carrying only one of them is not a match.
Plugin.define do
  name "OpenCOOP"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies OpenCOOP, the opencode team-collaboration plugin, from its 'OpenCOOP - Team Collaboration' landing title together with the 'Initializing OpenCOOP' shell marker, and extracts the release from the landing version badge."
  website "https://github.com/Pajand/opencoop"

  matches [
    {
      :search => "body",
      :regexp => /<title[^>]*>\s*OpenCOOP\s*-\s*Team\s+Collaboration\s*<\/title>[\s\S]{0,16000}?Initializing\s+OpenCOOP/i,
      :version => /<title[^>]*>\s*OpenCOOP\s*-\s*Team\s+Collaboration\s*<\/title>[\s\S]{0,16000}?<span\b[^>]*\bclass=["']version["'][^>]*>\s*v?([0-9]+(?:\.[0-9]+){1,3})\s*<\/span>/i,
      :name => "OpenCOOP landing shell and release",
    },
  ]
end
