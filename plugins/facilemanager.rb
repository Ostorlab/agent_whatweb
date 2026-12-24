##
# facileManager fingerprint for the asset inventory and vulnerable-component
# matching.
#
# facileManager serves its unauthenticated login form from the web root. The
# shipped printHeader()/printLoginForm() templates put the product name in the
# title and load the module's own CSS and JS with the core release in the
# `?ver=` query:
#
#   <title>Login &lsaquo; facileManager</title>
#   <link rel="shortcut icon"
#         href="/fm-modules/facileManager/images/favicon.png" />
#   <link rel="stylesheet"
#         href="/fm-modules/facileManager/css/login.css?ver=6.0.10" />
#
# Requiring the product name in the title together with the module asset path
# keeps a marketing page or a different product that merely mentions
# facileManager from matching. WhatWeb compiles a match's :version regex as the
# matcher, so the product window and the version capture are the same pattern;
# the release comes from the `?ver=` query the template appends to the module
# CSS/JS, not from a guess.
##
product_window = /<title[^>]{0,200}>[^<]{0,200}facileManager[^<]{0,200}<\/title>(?:(?!<title)[\s\S]){0,8192}?fm-modules\/facileManager\/(?:css|js)\/[^"']+\?ver=(\d+(?:\.\d+){1,3})/i

Plugin.define do
  name "facileManager"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the facileManager login landing from the product name in the title and the module CSS/JS asset path, and extracts the core release from the asset ?ver= query."
  website "https://github.com/facileManager/facileManager"

  matches [
    {
      :search => "body",
      :regexp => product_window,
      :version => product_window,
      :name => "facileManager login title, module assets and release",
    },
  ]
end
