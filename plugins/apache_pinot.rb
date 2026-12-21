##
# Apache Pinot fingerprint for the asset inventory and vulnerable-component
# matching.
#
# The Pinot Controller answers its landing at `/` with the product UI document:
#
#   <meta name="description" content="Pinot Controller UI" />
#   <title>Apache Pinot</title>
#   ...
#   Please enable JavaScript to use Apache Pinot UI
#
# and every Controller response carries the product-specific
# `Pinot-Controller-Host` and `Pinot-Controller-Version` headers. The landing
# does not carry the release; the CVE-2026-138352 rule reads the Controller
# `/version` resource itself, so version extraction is a gap here.
##
Plugin.define do
  name "Apache Pinot"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the Apache Pinot Controller from its Pinot-Controller-* response headers or from the Controller UI landing title and description. The landing carries no release, so version extraction is a gap."
  website "https://pinot.apache.org/"

  matches [
    {
      :search => "headers",
      :regexp => /^Pinot-Controller-(?:Host|Version):/i,
      :name => "Pinot Controller response header",
    },
    {
      :search => "body",
      :regexp => /\A(?=[\s\S]*?Pinot Controller UI)(?=[\s\S]*?<title>Apache Pinot<\/title>)/,
      :name => "Pinot Controller UI landing",
    },
  ]
end
