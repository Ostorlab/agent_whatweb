##
# local-content-share fingerprint for the asset inventory and
# vulnerable-component matching.
#
# Tanq16 local-content-share is a self-hosted file/snippet sharing server. The
# shipped landing template (`templates/index.html`) renders the exact document
# title "Local Content Share", the "Local-Content-Share" heading and the PWA
# manifest link:
#
#   <title>Local Content Share</title>
#   <link rel="manifest" href="/manifest.json">
#   <h1 class="text-3xl sm:text-4xl font-bold text-mauve">Local-Content-Share</h1>
#
# Requiring all three in the shipped order keeps a generic share page, a blog
# post or a different product that merely mentions local-content-share from
# matching. Every tag scan is bounded, and the gaps between the markers are
# capped so a page that repeats one marker cannot make the match walk the
# whole document.
#
# The landing carries no release. Every release through v37 is affected by
# CVE-2026-159174 and upstream main still builds the same handler, so version
# extraction is not needed by the companion Asteroid rule and is a recorded
# gap for the inventory.
##
title_marker = /<title[^>]{0,200}>\s*Local Content Share\s*<\/title[^>]{0,200}>/i
manifest_marker = /<link(?=[^>]{0,300}\/manifest\.json)[^>]{0,300}>/i
brand_marker = /<h1[^>]{0,300}>\s*Local-Content-Share\s*<\/h1[^>]{0,300}>/i
product_window = /#{title_marker.source}(?:(?!<title)[\s\S]){0,60000}?#{manifest_marker.source}(?:(?!<title)[\s\S]){0,60000}?#{brand_marker.source}/i

Plugin.define do
  name "local-content-share"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Tanq16 local-content-share from its exact landing title, PWA manifest link and Local-Content-Share heading in the shipped order. The landing carries no release, so version extraction is a gap."
  website "https://github.com/Tanq16/local-content-share"

  matches [
    {
      :search => "body",
      :regexp => product_window,
      :name => "local-content-share landing title, manifest and heading",
    },
  ]
end
