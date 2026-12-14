##
# ToolJet fingerprint for the asset inventory and vulnerable-component
# matching.
#
# ToolJet serves a static single-page shell on every route. The landing title
# is the generic "Loading..."; WhatWeb at its default aggression does not run
# scripts, so the product markers are the shell's own markup:
#
#   <div id="app-loader" ...>
#   <script src="assets/libs/pyodide-0.23.2/pyodide.js"></script>
#   <link rel="icon" href="assets/images/logo.svg" ... />
#
# Requiring all three together avoids matching the many dashboards that use an
# #app-loader div or ship Pyodide. The landing carries no release, so version
# extraction is a recorded gap; the companion CVE-2026-151643 rule is
# behavioural and does not need it.
##
Plugin.define do
  name "ToolJet"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the ToolJet single-page login/setup shell from its static app-loader, bundled Pyodide and logo markers. The landing carries no release, so version extraction is a gap."
  website "https://github.com/ToolJet/ToolJet"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*id="app-loader")(?=.*assets\/libs\/pyodide-)(?=.*assets\/images\/logo\.svg)/mi,
      :name => "ToolJet app-loader, bundled Pyodide and logo",
    },
  ]
end
