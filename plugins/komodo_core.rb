##
# Komodo Core fingerprint for the asset inventory and vulnerable-component
# matching.
#
# Komodo Core (moghtech/komodo) serves its React web UI from the application
# root. The shipped index document carries the static `Komodo` title, the
# `apple-mobile-web-app-title` metadata and the `/manifest.json` link; the
# title is rendered by the client bundle, so a custom KOMODO_TITLE does not
# change the served document. The landing names no application release, so the
# plugin does not extract a version; the companion CVE-2026-133538 rule reads
# the unauthenticated `/version` and `/read` endpoints itself.
##
Plugin.define do
  name "Komodo"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Komodo Core (moghtech/komodo), the self-hosted deployment platform, from its web UI landing: the static Komodo title, the apple-mobile-web-app-title metadata and the shipped manifest.json link. The landing carries no application release, so version extraction is a gap."
  website "https://github.com/moghtech/komodo"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title>\s*Komodo\s*<\/title>)(?=.*<meta(?=[^>]*name=["']apple-mobile-web-app-title["'])[^>]*content=["']Komodo["'])(?=.*<link(?=[^>]*rel=["']manifest["'])[^>]*href=["']\/manifest\.json["'])/mi,
      :name => "Komodo Core web UI",
    },
  ]
end
