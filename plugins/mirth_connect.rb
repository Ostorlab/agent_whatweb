##
# Mirth Connect / Open Integration Engine / BridgeLink fingerprint.
#
# The three products share the same "Service Available" landing template from
# the Mirth Connect code base (Open Integration Engine is its community
# continuation and BridgeLink is Innovar Healthcare's distribution):
#
#   <title>Mirth Connect</title>            (or Open Integration Engine / BridgeLink)
#   <h1>Service Available</h1>
#   <p>The backend service is running.</p>
#   <a href="/api">Go to API</a>
#
# The landing carries no release. The Asteroid CVE-2026-128050 rule reads the
# unauthenticated `/api/server/version` document itself, so version extraction
# is a recorded gap for this plugin rather than a second request here.
#
# WhatWeb runs at its default aggression (one request per target plus
# redirects), so only the landing response is available. The exact product
# title, the service heading and the API link are all shipped by the product
# template; a generic "Service Available" page or a prose mention without the
# exact title does not match.
##
Plugin.define do
  name "Mirth Connect"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Mirth Connect, Open Integration Engine and BridgeLink from their shared Service Available landing page: the exact product title together with the service heading and the /api link. The landing carries no release; the CVE rule reads /api/server/version itself."
  website "https://github.com/OpenIntegrationEngine/engine"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*(?:Mirth Connect|Open Integration Engine|BridgeLink)\s*<\/title>)(?=.*<h1[^>]*>\s*Service Available\s*<\/h1>)(?=.*href=["']\/api["'])/mi,
      :name => "Mirth Connect family landing title, service heading and API link",
    },
  ]
end
