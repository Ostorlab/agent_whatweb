##
# OpenShift oauth-proxy fingerprint for the asset inventory and
# vulnerable-component matching.
#
# OpenShift oauth-proxy serves a sign-in document when an unauthenticated
# request reaches a protected path and `--skip-provider-button` is not set.
# The document carries the OpenShift login button and the project footer:
#
#   Log in with OpenShift
#   Secured with OpenShift oauth-proxy
#
# The document carries no release, so this plugin records the product only; the
# companion CVE-2026-140330 rule reads the sign-in page itself and checks the
# skip-auth behaviour. A deployment that redirects straight to an external
# identity provider without serving the page is a recorded gap.
##
Plugin.define do
  name "OpenShift oauth-proxy"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "OpenShift oauth-proxy, identified from its sign-in document's OpenShift login button and oauth-proxy footer. No release is present in the document."
  website "https://github.com/openshift/oauth-proxy"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*Log in with OpenShift)(?=.*OpenShift oauth-proxy)/mi,
      :name => "OpenShift login button and oauth-proxy footer",
    },
    {
      :search => "headers[set-cookie]",
      :regexp => /_oauth_proxy_csrf=/i,
      :name => "oauth-proxy CSRF cookie (sign-in-only redirect deployments)",
    },
  ]
end
