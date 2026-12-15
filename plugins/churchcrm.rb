##
# ChurchCRM fingerprint for the asset inventory and vulnerable-component
# matching.
#
# Every ChurchCRM release renders its unauthenticated pages through
# Include/HeaderNotLoggedIn.php, whose document title is
#
#   <title>ChurchCRM: <page title></title>
#
# The root request redirects to /session/begin, which renders "ChurchCRM:
# Login". Older releases use the same "ChurchCRM:" title prefix. Localized
# installs translate only the page title after the colon, so the prefix is
# the stable product marker.
#
# The login page carries no release string, so version extraction is a
# recorded gap; the companion Asteroid rules are behavioural and do not need
# it (CVE-2026-39339 middleware bypass; CVE-2026-83811 is a code-level
# traversal that is not reachable through the default route).
##
Plugin.define do
  name "ChurchCRM"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies ChurchCRM from the 'ChurchCRM:' document-title prefix on its unauthenticated login/setup pages. The page carries no release, so version extraction is a gap."
  website "https://github.com/ChurchCRM/CRM"

  matches [
    {
      :search => "body",
      :regexp => /<title[^>]*>\s*ChurchCRM:\s*[^<]+<\/title>/i,
      :name => "ChurchCRM document title",
    },
  ]
end
