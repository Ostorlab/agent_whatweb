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
#
# Both carry an authoritative release. Shiny for R and other htmltools users do
# not emit the `application/html-dependencies` meta or the
# `lib/shiny-<release>/shiny.js` asset path, and a page that merely mentions
# Shiny does not match.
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
  description "Identifies Shiny for Python from the py-htmltools application/html-dependencies manifest or the release-named lib/shiny-<release>/shiny.js asset, and extracts the framework release."
  website "https://shiny.posit.co/py/"

  matches [
    {
      :search => "body",
      :regexp => %r{<script[^>]*type="application/html-dependencies"[^>]*>[^<]*\bshiny\[\d+\.\d+(?:\.\d+)?\]}mi,
      :name => "Shiny for Python dependency manifest",
    },
    {
      :search => "body",
      :regexp => %r{<script[^>]*\bsrc="[^"]*\blib/shiny-\d+\.\d+(?:\.\d+)?/shiny\.js"}mi,
      :name => "Shiny for Python release asset",
    },
    {
      :search => "body",
      :version => %r{<script[^>]*type="application/html-dependencies"[^>]*>[^<]*\bshiny\[(\d+\.\d+(?:\.\d+)?)\]}mi,
      :name => "Shiny for Python release",
    },
    {
      :search => "body",
      :version => %r{<script[^>]*\bsrc="[^"]*\blib/shiny-(\d+\.\d+(?:\.\d+)?)/shiny\.js"}mi,
      :name => "Shiny for Python release from asset path",
    },
  ]
end
