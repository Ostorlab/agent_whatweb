##
# Memphis fingerprint for the asset inventory and vulnerable-component
# matching.
#
# Memphis (superstreamlabs/memphis, formerly memphis-broker) is a message
# broker with a web console served by the broker process on its management
# port. The exported console landing carries the exact product title
# "Memphis.dev Console" and the shipped description meta tag beginning
# "Memphis.dev console is designed to simplify your work...". Those markers do
# not appear on a generic console or on a page that only mentions Memphis.
#
# The landing does not name an application release, so the plugin does not
# extract a version. The companion CVE-2026-145825 rule reads the
# unauthenticated status document and login behaviour itself.
##
Plugin.define do
  name "Memphis"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the Memphis message broker from its exported web console landing: the exact Memphis.dev Console title and the shipped product description meta tag. The landing carries no application release, so version extraction is a gap."
  website "https://memphis.dev"

  matches [
    {
      :search => "body",
      :regexp => /<title>\s*Memphis\.dev Console\s*<\/title>/i,
      :name => "Memphis.dev Console title",
    },
    {
      :search => "body",
      :regexp => /<meta(?=[^>]*name=["']description["'])[^>]*content=["'][^"']*Memphis\.dev console/i,
      :name => "Memphis.dev console description meta",
    },
  ]
end
