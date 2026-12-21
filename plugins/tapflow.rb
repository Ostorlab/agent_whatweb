##
# Tapflow fingerprint for the asset inventory and vulnerable-component matching.
#
# Tapflow is a self-hosted iOS/Android simulator streaming platform. The relay
# serves its bundled dashboard (a Vite single-page application) as the landing
# document:
#
#   <title>tapflow</title>
#   <script type="module" src="/assets/index-C1Fo8g_c.js"></script>
#   <link rel="modulepreload" href="/assets/vendor-react-BlPSzrEe.js">
#   <div id="root"></div>
#
# Those four markers ship in every published relay release from 0.25.0 through
# 0.36.0; newer releases add the og:description link-preview meta but keep the
# bundle references. A title-only documentation page, a generic dashboard or a
# different product does not carry all four.
#
# The landing document exposes no release string: the version lives inside the
# hashed bundle filenames or the relay's package.json, neither of which the
# landing fetch reads. Version extraction is therefore not provided; the
# Asteroid CVE-2026-155382 rule reads the release from the relay package's own
# package.json through the traversal it confirms.
##
Plugin.define do
  name "Tapflow"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the Tapflow relay dashboard from its exact title, the root application element and the shipped index/vendor-react bundle references."
  website "https://github.com/jo-duchan/tapflow"

  four_marker_signature = (
    %q{(?=.*<title[^>]*>\s*tapflow\s*<\/title>)} +
    %q{(?=.*<div[^>]+id=["']root["'])} +
    %q{(?=.*<script[^>]+src=["'][^"']*\/assets\/index-[A-Za-z0-9_-]+\.js)} +
    %q{(?=.*<link[^>]+href=["'][^"']*\/assets\/vendor-react-[A-Za-z0-9_-]+\.js)}
  )

  matches [
    {
      :search => "body",
      :regexp => /\A#{four_marker_signature}/mi,
      :name => "Tapflow title, root element and dashboard bundle markers",
    },
  ]
end
