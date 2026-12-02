##
# MeepleStats fingerprint for the asset inventory and vulnerable-component
# matching.
#
# MeepleStats is a self-hosted board-game statistics application. Its shipped
# React front end is served from a static shell whose head carries the exact
# product title and the application's PWA manifest:
#
#   <title>MeepleStats</title>
#   <link rel="manifest" href="/manifest.webmanifest" />
#
# The landing carries no release. The CVE-2026-141328 rule reads /players
# itself, so version extraction is a recorded gap. The title alone is the
# product name, but the manifest link is required as well so a documentation
# page or a blog post titled "MeepleStats" is not matched.
##
Plugin.define do
  name "MeepleStats"
  authors [
    "Ostorlab",
  ]
  version "1.0"
  description "Identifies MeepleStats, the self-hosted board-game statistics application, from the exact product title and its shipped PWA manifest link. The landing exposes no release; the CVE-2026-141328 rule reads /players itself."
  website "https://github.com/TommyTheHuman/MeepleStats"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*MeepleStats\s*<\/title>)(?=.*<link[^>]*\brel=["']manifest["'][^>]*\bhref=["']\/manifest\.webmanifest["'])/mi,
      :name => "MeepleStats title and PWA manifest link",
    },
  ]
end
