##
# MagnusBilling fingerprint for the asset inventory and vulnerable-component
# matching.
#
# MagnusBilling (magnussolution/magnusbilling) serves its ExtJS single-page
# application from the web root.  The shipped `index.html` carries the exact
# product title `MagnusBilling` together with the application's static assets
# (`resources/init.css`, `resources/images/logo.ico`) and the `name-system`
# placeholder.  Those markers do not appear together on a generic billing or
# ExtJS console.
#
# The landing does not name an application release, so the plugin does not
# extract a version.  The companion CVE-2026-83804 rule reads the public
# `call0800Web` response behaviour itself.
##
Plugin.define do
  name "MagnusBilling"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies MagnusBilling, the open-source VoIP billing and management platform, from its single-page landing: the exact MagnusBilling title together with the shipped resources/init.css or resources/images/logo.ico asset. The landing carries no application release, so version extraction is a gap."
  website "https://github.com/magnussolution/magnusbilling"

  # Keep every pattern linear and bounded: WhatWeb runs every plugin regex on
  # every page, and an unbounded [\s\S]* lookahead backtracks on non-ASCII
  # pages. The shipped landing keeps these markers within a few KiB.
  matches [
    {
      :search => "body",
      :regexp => /<title[^>]*>\s*MagnusBilling\s*<\/title>.{0,8192}?resources\/(?:init\.css|images\/logo\.ico)/im,
      :name => "MagnusBilling title and shipped resource",
    },
    {
      :search => "body",
      :regexp => /resources\/(?:init\.css|images\/logo\.ico).{0,8192}?<title[^>]*>\s*MagnusBilling\s*<\/title>/im,
      :name => "MagnusBilling shipped resource and title",
    },
    {
      :search => "body",
      :regexp => /<title[^>]*>\s*MagnusBilling\s*<\/title>.{0,8192}?id=["']name-system["']/im,
      :name => "MagnusBilling title and loading shell",
    },
  ]
end
