##
# Mycodo fingerprint for the asset inventory and vulnerable-component matching.
#
# Mycodo is an open-source environmental controller / automation platform.  Its
# shipped layout renders the release in the public landing and login pages:
#
#   <meta name="apple-mobile-web-app-title" content="Mycodo <release>">
#   <meta name="application-name" content="Mycodo <release>">
#   <title>... - Mycodo <release></title>
#
# The release is therefore part of the unauthenticated landing response, which
# is what the CVE-2026-145811 companion rule gates on.  This plugin makes no
# extra request and matches only the product-specific meta/title markers, not a
# body mention of the name.
##
Plugin.define do
  name "Mycodo"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Mycodo, the open-source environmental controller and automation platform, from the release-bearing application-name/apple-mobile-web-app-title meta tags and the '- Mycodo <release>' title suffix its shipped layout renders on the public landing and login pages."
  website "https://github.com/kizniche/Mycodo"

  matches [
    {
      :search => "body",
      :regexp => /<meta(?=[^>]*name=["'](?:application-name|apple-mobile-web-app-title)["'])[^>]*content=["']Mycodo\s+\d/i,
      :name => "Mycodo application-name meta",
    },
    {
      :search => "body",
      :version => /<meta(?=[^>]*name=["'](?:application-name|apple-mobile-web-app-title)["'])[^>]*content=["']Mycodo\s+(\d+\.\d+(?:\.\d+)*)["']/i,
      :name => "Mycodo meta release",
    },
    {
      :search => "body",
      :regexp => /<title[^>]*>[^<]*-\s*Mycodo\s+\d/i,
      :name => "Mycodo title suffix",
    },
    {
      :search => "body",
      :version => /<title[^>]*>[^<]*-\s*Mycodo\s+(\d+\.\d+(?:\.\d+)*)/i,
      :name => "Mycodo title release",
    },
  ]
end
