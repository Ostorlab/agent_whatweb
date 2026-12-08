##
# Apereo CAS fingerprint for the asset inventory and vulnerable-component
# matching.
#
# The CAS login page is served by the `cas-server-webapp-*` WAR.  Its shipped
# layout carries the product-specific title "CAS - Central Authentication
# Service Login", the login form (id="fm1" / name="execution") and the
# "Powered by Apereo CAS" footer link.  The footer also renders the build
# release in a `<code class="version">` element, e.g.
#
#   <code class="version">7.3.8.2 8/25/26, 5:24 PM</code>
#
# That release is what the companion theme-header SpEL exposure check gates on.
# The plugin makes no extra request: at WhatWeb's default aggression it matches
# only the landing/login response.
##
Plugin.define do
  name "Apereo CAS"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Apereo CAS, the open-source central authentication service, from its CAS login title and its 'Powered by Apereo CAS' footer link. The release is extracted from the footer <code class=\"version\"> element when present."
  website "https://github.com/apereo/cas"

  matches [
    {
      :search => "body",
      :regexp => /<title[^>]*>\s*CAS\s*-\s*Central Authentication Service/i,
      :name => "CAS login title",
    },
    {
      :search => "body",
      :regexp => /<a[^>]*href=["']https:\/\/github\.com\/apereo\/cas["'][^>]*>\s*Apereo CAS\s*<\/a>/i,
      :name => "Apereo CAS footer link",
    },
    {
      :search => "body",
      :version => /<a[^>]*href=["']https:\/\/github\.com\/apereo\/cas["'][^>]*>\s*Apereo CAS\s*<\/a>[\s\S]{0,2000}?<code[^>]*class=["'][^"']*\bversion\b[^"']*["'][^>]*>\s*([0-9]+(?:\.[0-9]+){2,3})/i,
      :name => "Apereo CAS footer release",
    },
  ]
end
