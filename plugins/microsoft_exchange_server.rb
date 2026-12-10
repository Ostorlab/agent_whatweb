##
# Microsoft Exchange Server fingerprint for the asset inventory and
# vulnerable-component matching.
#
# Exchange's Outlook Web App virtual directory adds the server build to the
# `X-OWA-Version` response header, for example:
#
#   X-OWA-Version: 15.2.2562.57
#
# Microsoft documents the header as exposing the Exchange server build (see the
# Microsoft Q&A "Exposed X-OWA-Version HTTP Header reveals Exchange server Build
# number"). The Companion Asteroid checks read the same build for the Exchange
# Server Subscription Edition advisories. The header names Exchange and the
# release, so the component can be matched to those advisories.
#
# The plugin uses WhatWeb's landing response (plus redirects at the default
# aggression) and makes no extra request. Exchange 2019 and Subscription
# Edition share the 15.2 branch, so the version is reported as observed rather
# than interpreted.
# This plugin deliberately covers Exchange 2013 and later; Exchange 2010
# remains outside the canonical plugin scope.
##
Plugin.define do
  name "Microsoft Exchange Server"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Microsoft Exchange Server 2013 and later. The Outlook Web App virtual directory publishes the server build in the X-OWA-Version response header, which identifies the product and the observed release for the asset inventory and vulnerable-component matching."
  website "https://learn.microsoft.com/exchange/"

  build_pattern = /\A\s*(15\.(?:0|1|2)\.(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4}))\s*\z/
  matches [
    {
      :search => "headers[x-owa-version]",
      :regexp => build_pattern,
      :version => build_pattern,
      :name => "X-OWA-Version Exchange build header",
    },
  ]
end
