##
# Versity Gateway fingerprint for the asset inventory and vulnerable-component
# matching.
#
# Versity Gateway (versitygw) is an S3 protocol gateway. Its S3 API answers an
# unauthenticated `GET /` with an S3 `AccessDenied` XML error and sets the
# exact `Server: VERSITYGW` response header (a constant in the product's
# server configuration). The header carries no release, so the plugin does not
# extract a version; the companion CVE-2026-64854 rule tests the LDAP
# access-key lookup behaviour itself.
##
Plugin.define do
  name "Versity Gateway"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Versity Gateway (versitygw), the open-source S3 protocol gateway, from the exact VERSITYGW Server header its S3 API emits on the unauthenticated root response. The header carries no release, so version extraction is a gap."
  website "https://github.com/versity/versitygw"

  matches [
    {
      :search => "headers[server]",
      :regexp => /(?:^|,)\s*VERSITYGW(?:\/[0-9][^\s,]*)?\s*(?:,|$)/i,
      :name => "Versity Gateway Server header",
    },
  ]
end
