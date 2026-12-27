# WhatWeb plugin for OpenCOOP, the opencode team-collaboration plugin.
#
# OpenCOOP serves its single-page shell from `/ui/`, and `/` redirects there.
# The shell carries the exact `OpenCOOP - Team Collaboration` title, the
# `Initializing OpenCOOP` loading marker and a version badge whose text is the
# package release (for example `v1.15.0`). Anything else that only mentions the
# product name is not a match.
Plugin.define do
  name "OpenCOOP"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies OpenCOOP, the opencode team-collaboration plugin, from its 'OpenCOOP - Team Collaboration' landing title and 'Initializing OpenCOOP' shell, and extracts the release from the landing version badge."
  website "https://github.com/Pajand/opencoop"

  matches [
    {
      :search => "body",
      :regexp => /<title[^>]*>\s*OpenCOOP\s*-\s*Team\s+Collaboration\s*<\/title>/i,
      :name => "OpenCOOP landing title",
    },
    {
      :search => "body",
      :regexp => /Initializing\s+OpenCOOP\.\.\./i,
      :name => "OpenCOOP loading marker",
    },
    {
      :search => "body",
      :version => /<title[^>]*>\s*OpenCOOP\s*-\s*Team\s+Collaboration\s*<\/title>[\s\S]{0,16000}?<span\b[^>]*\bclass=["']version["'][^>]*>\s*v?([0-9]+(?:\.[0-9]+){1,3})\s*<\/span>/i,
      :name => "OpenCOOP version badge",
    },
  ]
end
