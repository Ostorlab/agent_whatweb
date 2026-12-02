##
# Mercury fingerprint for the asset inventory and vulnerable-component matching.
#
# Mercury (mljar/mercury) is the open-source framework for turning Python
# notebooks into interactive web apps. In standalone mode it serves its own
# landing page and a Mercury-branded login page. The 3.2.x pages carry the
# product's `--mercury-` theme variables; the 3.0.x login page keeps the stock
# Jupyter login form with the Mercury title. Neither page exposes a release, so
# version extraction is a gap; the companion CVE-2026-142241 rule reads the
# contents-route behaviour itself. The 3.0.x login page predates the theme
# variables, so the second match keys on the stock Jupyter login form instead.
##
Plugin.define do
  name "Mercury"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the Mercury standalone notebook app from its landing and login documents: the Mercury title with the product's --mercury- theme variables, or the Mercury title on the stock Jupyter login form. The pages carry no release, so version extraction is a gap."
  website "https://github.com/mljar/mercury"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*Mercury\s*<\/title>)(?=.*--mercury-)/mi,
      :name => "Mercury theme marker",
    },
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*Mercury\s*<\/title>)(?=.*name=["']_xsrf["'])(?=.*id=["']password_input["'])/mi,
      :name => "Mercury Jupyter login",
    },
  ]
end
