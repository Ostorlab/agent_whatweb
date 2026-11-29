##
# Synaplan fingerprint for the asset inventory and vulnerable-component
# matching.
#
# Synaplan is an open-source, self-hosted AI chat and knowledge platform. The
# frontend landing carries:
#
#   <title>Synaplan</title>
#   <meta name="apple-mobile-web-app-title" content="Synaplan" />
#   <link rel="manifest" href="/site.webmanifest" />
#
# The landing does not carry a release. The public OpenAPI document at
# /api/doc.json does, but WhatWeb at default aggression only fetches the
# landing, so version extraction is a gap; the companion CVE-2026-138113 rule
# reads /api/doc.json itself.
##
Plugin.define do
  name "Synaplan"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Synaplan, the open-source AI chat and knowledge platform, from its exact landing title plus the Apple web-app title or the site manifest. The landing carries no release; version extraction is a gap."
  website "https://github.com/metadist/synaplan"

  matches [
    {
      :search => "body",
      :regexp => %r{\A(?=.*<title[^>]*>\s*Synaplan\s*</title>)(?=.*<meta[^>]+name=["']apple-mobile-web-app-title["'][^>]+content=["']Synaplan["'])}mi,
      :name => "Synaplan landing title and Apple web-app title",
    },
    {
      :search => "body",
      :regexp => %r{\A(?=.*<title[^>]*>\s*Synaplan\s*</title>)(?=.*<link[^>]+rel=["']manifest["'][^>]+href=["']/site\.webmanifest["'])}mi,
      :name => "Synaplan landing title and site manifest",
    },
  ]
end
