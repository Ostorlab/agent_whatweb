##
# Pinry fingerprint for the asset inventory and vulnerable-component matching.
#
# Pinry is the self-hosted image bookmarking application. Its shipped Vue SPA
# landing (pinry-spa/public/index.html) is served at the web root and carries
# the exact product title, the packaged favicon link and the `id="app"` mount:
#
#   <title>Pinry</title>
#   <link rel="icon" href="/favicon.png">
#   <div id="app"></div>
#
# The landing carries no release, so the plugin does not extract a version; the
# companion CVE-2026-159433 rule reads the public API behaviour itself.
##
Plugin.define do
  name "Pinry"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the Pinry self-hosted image bookmarking SPA landing from its exact title, the shipped favicon.png link and the id=\"app\" mount. The landing carries no release, so version extraction is a gap."
  website "https://github.com/pinry/pinry"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=[\s\S]{0,4000}?<title>\s*Pinry\s*<\/title>)(?=[\s\S]{0,4000}?href="[^"]*favicon\.png")(?=[\s\S]{0,4000}?id="app")/mi,
      :name => "Pinry title, favicon and app mount",
    },
  ]
end
