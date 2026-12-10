##
# Microsoft Exchange Server fingerprint for the asset inventory and
# vulnerable-component matching.
#
# Exchange OWA answers the site root with a redirect to the OWA landing and
# includes the installed four-part build in the X-OWA-Version response header
# (for example 15.2.2562.58). The header is specific to Exchange OWA, so the
# plugin matches it and extracts the build. It uses only the landing response
# that WhatWeb already requests at its default aggression.
##
Plugin.define do
  name "Microsoft Exchange Server"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Microsoft Exchange Server from the X-OWA-Version response header and extracts the installed build. The header is served by Outlook Web App (OWA); a server that hides or strips it is not fingerprinted. The build header is a version observation, not proof of a patch level."
  website "https://learn.microsoft.com/en-us/exchange/"

  matches [
    {
      :name => "X-OWA-Version HTTP header",
      :search => "headers[x-owa-version]",
      :version => /^\s*(\d{1,3}\.\d{1,3}\.\d{1,5}\.\d{1,5})\s*$/,
    },
  ]
end
