##
# Mailu fingerprint for the asset inventory and vulnerable-component matching.
#
# Mailu is an open-source mail server. Its public SSO login page (the page the
# webmail/admin root redirects to when unauthenticated) carries both the product
# title and the brand element:
#
#   <title>Mailu-Admin | example.test</title>
#   <img class="brand-image mailu-logo ..." alt="Mailu">
#
# The login page does not expose the Mailu release. The companion
# CVE-2026-149986 rule is behavioural, so version extraction here is a
# recorded gap.
##
Plugin.define do
  name "Mailu"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the Mailu mail server from its public SSO login page title and mailu-logo brand marker. The page carries no release, so version extraction is a gap."
  website "https://mailu.io"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*Mailu-Admin)(?=.*mailu-logo)/mi,
      :name => "Mailu admin login title and brand",
    },
  ]
end
