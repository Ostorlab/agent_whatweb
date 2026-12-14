##
# ConvertX fingerprint for the asset inventory and vulnerable-component
# matching.
#
# ConvertX (C4illin/ConvertX) is a self-hosted file converter. Its landing is
# the login or first-run setup page. Both HTML pages carry the exact product
# title and the web manifest link:
#
#   <title>ConvertX | Login</title>          (or | Setup / Register / ...)
#   <link rel="manifest" href="/site.webmanifest"/>
#
# and the shared footer renders `Powered by ConvertX v0.20.0`, which gives the
# inventory an authoritative release for component matching.
#
# A deployment behind WEBROOT serializes the same page as a JSON props tree
# (`"title":"ConvertX | Setup"` plus `"webroot":"/convertx"`), so the second
# match covers that form without matching an unrelated SPA.
#
# The companion Asteroid CVE-2026-150767 rule reads the manifest/landing and
# then exercises the history route; this plugin performs no extra request.
##
Plugin.define do
  name "ConvertX"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies ConvertX from its login/setup title and web manifest link, or from the WEBROOT JSON props page, and extracts the release from the shared footer."
  website "https://github.com/C4illin/ConvertX"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*ConvertX \| (?:Login|Setup|Register|Results|Account)\s*<\/title>)(?=.*href="[^"]*\/site\.webmanifest")/mi,
      :name => "ConvertX title and web manifest link",
    },
    {
      :search => "body",
      :regexp => /\A(?=.*"title"\s*:\s*"ConvertX \| (?:Login|Setup|Register|Results|Account)")(?=.*"webroot"\s*:)/mi,
      :name => "ConvertX JSON page title and webroot",
    },
    {
      :search => "body",
      :version => /\A(?=.*<title[^>]*>\s*ConvertX \| (?:Login|Setup|Register|Results|Account)\s*<\/title>)(?=.*href="[^"]*\/site\.webmanifest")(?=.*Powered by\s*(?:<[^>]*>\s*)*ConvertX\s*(?:<[^>]*>\s*)*v(\d+\.\d+\.\d+))/mi,
      :name => "ConvertX release footer",
    },
  ]
end
