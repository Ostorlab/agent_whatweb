##
# Stork fingerprint for the asset inventory and vulnerable-component
# matching.
#
# ISC Stork is the dashboard for Kea DHCP and BIND 9 DNS servers. Its
# single-page landing is an Angular application with the exact title "Stork"
# and hashed polyfills/main entry points. The landing carries no release, so
# the version is a recorded fingerprint gap; the CVE-2026-112196 detector
# reads /api/version itself.
##
Plugin.define do
  name "Stork"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "ISC Stork is the dashboard for Kea DHCP and BIND 9 DNS servers. Its Angular single-page landing is identified by the 'Stork' title and the hashed polyfills/main entry points; the landing does not carry the release."
  website "https://www.isc.org/stork/"

  matches [
    {
      :regexp => /<title>\s*Stork\s*<\/title>[\s\S]{0,6000}?<(?:script|link)[^>]*(?:polyfills|main)-[A-Z0-9]{4,}\.(?:js|css)/i,
      :name => "Stork Angular landing",
    },
  ]
end
