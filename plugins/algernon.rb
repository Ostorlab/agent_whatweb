##
# Algernon fingerprint for the asset inventory and vulnerable-component
# matching.
#
# Algernon (xyproto/algernon) is a self-contained pure-Go web server. Its
# default HTTP responses carry `Server: Algernon <release>`; `--servername`
# overrides it, which is a recorded fingerprint gap. The header names the
# product and the release, so the component can be matched to CVE-2026-68548
# and later advisories.
##
Plugin.define do
  name "Algernon"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Algernon is a self-contained Go web server. Its default Server header is 'Algernon <release>', which identifies the product and the release for the asset inventory and vulnerable-component matching."
  website "https://github.com/xyproto/algernon"

  matches [
    {
      :search => "headers[server]",
      :regexp => /^Algernon(?:\s+|\/)\d/i,
      :name => "Algernon server header",
    },
    {
      :search => "headers[server]",
      :version => /^Algernon(?:\s+|\/)\s*v?(\d+(?:\.\d+){1,3})/i,
    },
  ]
end
