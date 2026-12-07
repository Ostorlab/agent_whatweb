##
# GuppY fingerprint for the asset inventory and vulnerable-component matching.
#
# GuppY is a French flat-file PHP CMS (no database). Its generated pages carry
# the CMS generator meta tag and an HTML comment naming the installed release:
#
#   <meta name="generator" content="GuppY CMS" />
#   <!--[  GuppY v6.00.22 CeCILL Copyright (C) 2005-2026 by Laurent Duveau - https://www.freeguppy.org/  ]-->
#
# The release in that comment is the authoritative package version rendered by
# the CMS, so the inventory gets a version for component matching. The
# companion Asteroid CVE-2026-146750 rule reads the same landing and then
# probes the upload editor's authentication behaviour; this plugin performs no
# extra request.
#
# WhatWeb precompiles the :version regexp as the match regexp, so that single
# expression must both identify the product and capture the release. The
# generator meta is a separate, version-less product marker so a landing that
# omits the release comment is still identified as GuppY.
##
Plugin.define do
  name "GuppY"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies GuppY, a French flat-file PHP CMS, from its generator meta tag and release comment."
  website "https://www.freeguppy.org/"

  matches [
    {
      :search => "body",
      :version => /<!--\[\s*GuppY\s+v?([0-9]+(?:\.[0-9]+)+)\s+CeCILL/i,
      :name => "GuppY release comment",
    },
    {
      :search => "body",
      :regexp => /<meta(?=[^>]*\bname=["']generator["'])[^>]*\bcontent=["']GuppY(?:\s+CMS)?["']/i,
      :name => "GuppY generator meta",
    },
  ]
end
