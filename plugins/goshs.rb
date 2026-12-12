##
# goshs fingerprint for the asset inventory and vulnerable-component
# matching.
#
# goshs (goshs-labs/goshs) serves an HTML directory listing whose <title> is
# the product name, the release and the served path:
#
#   <title>goshs v2.1.9 — /</title>
#
# and whose page carries the raw goshs-logo marker after that title. Requiring
# both markers avoids matching a page that mentions goshs only in prose.
#
# A webroot protected by .goshs returns a 401 error page that retains the
# product title and raw goshs-logo marker, so its product and release are identified too.
# This is product inventory only, not confirmation of an authentication issue.
##
Plugin.define do
  name "goshs"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the goshs directory-listing landing from its product title (which carries the release) and a raw goshs-logo marker following it."
  website "https://github.com/goshs-labs/goshs"

  matches [
    {
      :search => "body",
      :regexp => /<title[^>]*>\s*goshs\s+v?(\d+(?:\.\d+){1,3})\s+[—-][^<]*<\/title>(?=[\s\S]*goshs-logo)/i,
      :version => /<title[^>]*>\s*goshs\s+v?(\d+(?:\.\d+){1,3})\s+[—-][^<]*<\/title>(?=[\s\S]*goshs-logo)/i,
      :name => "goshs title, release and logo",
    },
  ]
end
