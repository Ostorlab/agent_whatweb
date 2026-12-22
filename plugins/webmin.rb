##
# Webmin fingerprint for the asset inventory and vulnerable-component matching.
#
# Webmin's login page is served by miniserv. The page carries the product
# title "Login to Webmin" and the login form action used by the active login
# mode (`session_login.cgi` for the Webmin password login, `pam_login.cgi` for
# the PAM conversation login). A page that only mentions Webmin or only carries
# a generic MiniServ header is not the product.
#
# The landing page carries no release. The response `Server` header is
# `MiniServ` without a version on the unauthenticated login page, so version
# extraction is a recorded gap; the companion Asteroid CVE-2026-156569 rule
# reads the login flow itself.
##
Plugin.define do
  name "Webmin"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Webmin, the Unix system administration web interface, from its exact Login to Webmin page and the miniserv login form action. The unauthenticated landing carries no release, so version extraction is a gap."
  website "https://github.com/webmin/webmin"

  matches [
    {
      :search => "body",
      # Both the product page heading/title and the miniserv login form action
      # are shipped by Webmin and sit within a few KiB of each other. A generic
      # MiniServ header or a page that merely mentions Webmin does not carry
      # both. The 2 KiB window keeps a page that repeats one marker from
      # walking the window for every occurrence.
      :regexp => /(?:>\s*Login\s+to\s+Webmin\s*<[\s\S]{0,2048}?action\s*=\s*['"]?\/?\s*(?:session|pam)_login\.cgi|action\s*=\s*['"]?\/?\s*(?:session|pam)_login\.cgi[\s\S]{0,2048}?>\s*Login\s+to\s+Webmin\s*<)/i,
      :name => "Webmin login page and miniserv form action",
    },
  ]
end
