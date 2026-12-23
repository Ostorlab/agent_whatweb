##
# OpenDeepWiki fingerprint for the asset inventory and vulnerable-component
# matching.
#
# OpenDeepWiki (AIDotNet/OpenDeepWiki) is a self-hosted AI repository
# knowledge base. Its Next.js frontend renders the exact document title
# "OpenDeepWiki" together with the application name and an English site
# description emitted by `web/lib/repo-seo.ts`:
#
#   <title>OpenDeepWiki</title>
#   <meta name="application-name" content="OpenDeepWiki"/>
#   <meta name="description" content="AI-powered code knowledge base for
#     repository analysis and documentation generation"/>
#
# Requiring the exact title together with the application-name meta or the
# exact description keeps a blog post, a repository README or a different
# product that merely mentions OpenDeepWiki from matching. The markers are
# looked for within a bounded window so a page that repeats one of them cannot
# make the match walk the whole document.
#
# The landing page carries no release. The release is exposed by the public
# `/api/system/version` document on the backend API, which WhatWeb does not
# fetch at its default aggression, so version extraction is a recorded gap;
# the companion Asteroid CVE-2026-158247 rule reads that document itself.
##
title_marker = /<title[^>]*>\s*OpenDeepWiki\s*<\/title\s*>/i
application_marker = /<meta(?=[^>]{0,400}?\bapplication-name\b)(?=[^>]{0,400}?\bOpenDeepWiki\b)[^>]*>/i
description_marker = /<meta(?=[^>]{0,500}?\bdescription\b)(?=[^>]{0,600}?AI-powered code knowledge base)[^>]*>/i
product_window = /(?:#{title_marker.source}(?:(?!<title)[\s\S]){0,2048}?(?:#{application_marker.source}|#{description_marker.source})|(?:#{application_marker.source}|#{description_marker.source})(?:(?!<title)[\s\S]){0,2048}?#{title_marker.source})/i

Plugin.define do
  name "OpenDeepWiki"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies OpenDeepWiki, the AI repository knowledge base, from its exact landing title together with the OpenDeepWiki application-name meta or the English site description. The landing carries no release, so version extraction is a gap."
  website "https://github.com/AIDotNet/OpenDeepWiki"

  matches [
    {
      :search => "body",
      :regexp => product_window,
      :name => "OpenDeepWiki title and application metadata",
    },
  ]
end
