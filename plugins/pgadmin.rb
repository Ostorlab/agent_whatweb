##
# pgAdmin fingerprint for the asset inventory and vulnerable-component
# matching.
#
# pgAdmin 4 serves the login page from the server root (or a mount prefix) with
# a 401 and the `<title>pgAdmin 4</title>` title. The page loads
# `pgadmin_commons.js` with an integer cache-buster (`?ver=91900` for 9.19,
# `?ver=92000` for 9.20); that integer is not the marketing release, so version
# extraction is a recorded gap. The CVE-2026-145783 rule reads the Kerberos
# login behaviour itself, so it does not depend on the fingerprint version.
#
# Require both the product title and the product asset so a page that only
# mentions pgAdmin in prose does not match.
##
Plugin.define do
  name "pgAdmin"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the pgAdmin 4 login page (served with a 401 at the root or a mount prefix) from its product title and the pgadmin_commons.js asset. The page carries an integer cache-buster, not the marketing release, so version extraction is a gap."
  website "https://www.pgadmin.org/"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*pgAdmin 4\s*<\/title>)(?=.*pgadmin_commons\.js\?ver=\d+)/mi,
      :name => "pgAdmin 4 title and pgadmin_commons asset",
    },
  ]
end
