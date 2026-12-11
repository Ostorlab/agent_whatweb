##
# XWiki Platform fingerprint for the asset inventory and vulnerable-component
# matching.
#
# XWiki serves a server-rendered page whose <html> element carries
# data-xwiki-* attributes and whose footer has the product licence marker and
# the platform version. The upstream WhatWeb xwiki.rb plugin matches the
# licence marker but its version regex expects the release directly after the
# footer element; modern XWiki wraps it in an anchor ("XWiki Jetty HSQLDB
# 17.10.10"), so the version was not extracted. This plugin adds the canonical
# vendor name and reads both the modern anchor form and the legacy form.
##
Plugin.define do
  name "XWiki Platform"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies XWiki Platform from its data-xwiki-* page attributes, licence footer and platform-version footer, including the modern anchor-wrapped release form. A page that only mentions the product does not match."
  website "https://www.xwiki.org/"

  matches [
    {
      :search => "body",
      :regexp => /data-xwiki-wiki="[^"]+"/i,
      :name => "XWiki Platform page data attributes",
    },
    {
      :search => "body",
      :regexp => /<div id="xwikilicence">/i,
      :name => "XWiki Platform licence footer",
    },
    {
      :version => /<div id="xwikiplatformversion">(?:\s*<a[^>]*>)?\s*(?:Powered by )?(?:XWiki(?:\s+Enterprise)?)[^<]*?([0-9]+(?:\.[0-9]+){1,3})/i,
      :offset => 0,
      :name => "XWiki Platform version (modern and legacy footer)",
    },
  ]
end
