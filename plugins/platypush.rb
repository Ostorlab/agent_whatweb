##
# Platypush fingerprint for the asset inventory and vulnerable-component
# matching.
#
# Platypush is a self-hosted automation platform whose unauthenticated
# `/login` and `/register` routes serve the shipped single-page application:
#
#   <title>platypush</title>
#   <link rel="manifest" href="/manifest.json">
#   ...
#   <div id="app"></div>
#
# Requiring the exact title together with the manifest link and the SPA mount
# point in the shipped order keeps a generic Vue/React page, a documentation
# page or a different product that merely mentions Platypush from matching.
# The markers are looked for within a bounded window so a page that repeats
# one of them cannot make the match walk the whole document.
#
# The landing carries no release. The companion Asteroid CVE-2026-159153 rule
# is behavioural and reads no version either, so version extraction is a
# recorded gap.
##
title_marker = /<title[^>]*>\s*platypush\s*<\/title\s*>/i
manifest_marker = /<link(?=[^>]{0,300}manifest\.json)[^>]*>/i
app_marker = /<div\s+id=["']app["']\s*>/i
product_window = /(?:#{title_marker.source}(?:(?!<title)[\s\S]){0,4096}?#{manifest_marker.source}(?:(?!<title)[\s\S]){0,2048}?#{app_marker.source}|#{manifest_marker.source}(?:(?!<title)[\s\S]){0,2048}?#{app_marker.source}(?:(?!<title)[\s\S]){0,4096}?#{title_marker.source})/i

Plugin.define do
  name "Platypush"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Platypush from its exact landing title together with the manifest link and the SPA mount point. The landing carries no release, so version extraction is a gap."
  website "https://github.com/blacklight/platypush"

  matches [
    {
      :search => "body",
      :regexp => product_window,
      :name => "Platypush title, manifest and app mount",
    },
  ]
end
