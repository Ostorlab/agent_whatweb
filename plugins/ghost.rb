##
# Ghost fingerprint for the asset inventory and vulnerable-component matching.
#
# Ghost is an open-source publishing platform. Its front end emits a generator
# meta on every rendered page:
#
#   <meta name="generator" content="Ghost 6.76">
#
# The release is the running Ghost version. A theme or an integration can
# filter the meta, so a match is an inventory signal rather than proof of the
# installed release. The regex anchors on the complete meta tag, so a page that
# only mentions "Ghost" in prose is not matched.
##
Plugin.define do
  name "Ghost"
  authors [
    "Ostorlab",
  ]
  version "1.0"
  description "Ghost publishing platform, identified from its generator meta. Extracts the release when present."
  website "https://ghost.org/"

  matches [
    {
      :search => "body",
      :regexp => %r{<meta(?=[^>]*\bname=["']generator["'])(?=[^>]*\bcontent=["']Ghost ([0-9]+\.[0-9]+(?:\.[0-9]+){0,2}(?:[-.][0-9A-Za-z]+(?:\.[0-9A-Za-z]+)*)?)["'])[^>]*>}i,
      :version => %r{<meta(?=[^>]*\bname=["']generator["'])(?=[^>]*\bcontent=["']Ghost ([0-9]+\.[0-9]+(?:\.[0-9]+){0,2}(?:[-.][0-9A-Za-z]+(?:\.[0-9A-Za-z]+)*)?)["'])[^>]*>}i,
      :name => "generator meta with release",
    },
    {
      :search => "body",
      :regexp => %r{<meta(?=[^>]*\bname=["']generator["'])(?=[^>]*\bcontent=["']Ghost["'])[^>]*>}i,
      :name => "generator meta",
    },
  ]
end
