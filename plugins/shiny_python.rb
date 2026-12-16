##
# Shiny for Python fingerprint for the asset inventory and vulnerable-component
# matching.
#
# Shiny for Python (posit-dev/py-shiny) renders its application landing with
# py-htmltools, which emits the framework dependency manifest:
#
#   <script type="application/html-dependencies">requirejs[2.3.6];jquery[3.6.0];shiny[1.9.0];...</script>
#
# and loads the framework asset from a release-named directory:
#
#   <script src="lib/shiny-1.9.0/shiny.js"></script>
#   <script src="lib/shiny-1.10.0/shiny.min.js"></script>
#
# The release-named `lib/shiny-<release>/shiny(.min).js` asset is specific to
# py-htmltools. Shiny for R also emits an `application/html-dependencies`
# manifest, but it names its entries `shiny-javascript[...]` (or, in older
# releases, `shiny[...]`) and loads `shared/shiny-<release>/shiny.min.js`, so
# the manifest alone is not a Python marker. The plugin therefore keys on the
# Python-specific asset path; a page that merely mentions Shiny does not match.
#
# The companion Asteroid CVE-2026-123726 rule reads the same landing marker and
# then compares a same-origin and a foreign-origin WebSocket handshake; this
# plugin performs no extra request.
##
Plugin.define do
  name "Shiny for Python"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Shiny for Python from the py-htmltools release-named lib/shiny-<release>/shiny.js or shiny.min.js asset and extracts the framework release."
  website "https://shiny.posit.co/py/"

  matches [
    {
      :search => "body",
      :regexp => %r{<script[^>]*\bsrc="[^"]*\blib/shiny-\d+\.\d+(?:\.\d+)?/shiny(?:\.min)?\.js"}mi,
      :name => "Shiny for Python release asset",
    },
    {
      :search => "body",
      :version => %r{<script[^>]*\bsrc="[^"]*\blib/shiny-(\d+\.\d+(?:\.\d+)?)/shiny(?:\.min)?\.js"}mi,
      :name => "Shiny for Python release from asset path",
    },
  ]
end
