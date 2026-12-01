Plugin.define do
  name "Cacti"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the Cacti network monitoring web interface from the exact login title and the cactiLoginLogo marker. The login footer prints the release as 'Version X.Y.Z | (c) ... The Cacti Group', so the fingerprint carries the version the Cacti advisory and 4HTTP2SHELL companion rule depend on."
  website "https://www.cacti.net"

  # WhatWeb applies every match independently, so the version regexp also
  # requires the Cacti login title and footer; a bare 'Version X.Y.Z |' line
  # on another product must not produce a Cacti fingerprint.
  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*Login to Cacti\s*<\/title>)(?=.*cactiLoginLogo)/mi,
      :name => "Cacti login title and logo marker",
    },
    {
      :search => "body",
      :version => /\A(?=.*<title[^>]*>\s*Login to Cacti\s*<\/title>)(?=.*class=['"]versionInfo['"][^>]*>\s*Version\s+([0-9]+\.[0-9]+\.[0-9]+)\s*\|\s*\(c\)[^<]*The Cacti Group)/mi,
      :name => "Cacti login footer version",
    },
  ]
end
