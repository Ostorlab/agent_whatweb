##
# XX-Net fingerprint for the asset inventory and vulnerable-component matching.
#
# XX-Net is a proxy tool whose launcher serves a small built-in web control.
# The landing is the launcher index page and carries both an exact product
# title and the product-namespaced favicon path:
#
#   <title>XX-Net</title>
#   <link rel="icon" href="/img/XX-Net/favicon.ico">
#
# The landing carries no release. The companion CVE-2026-149799 rule reads the
# /config?cmd=get_version document itself, so version extraction here is a
# recorded gap.
##
Plugin.define do
  name "XX-Net"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the XX-Net launcher web control from the exact landing title and its product-namespaced favicon. The landing carries no release, so version extraction is a gap."
  website "https://github.com/XX-net/XX-Net"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*XX-Net\s*<\/title>)(?=.*\/img\/XX-Net\/favicon\.ico)/mi,
      :name => "XX-Net landing title and favicon",
    },
  ]
end
