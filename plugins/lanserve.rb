##
# LANserve fingerprint for the asset inventory and vulnerable-component
# matching.
#
# LANserve (Dev-syphax/lanserve) serves a static HTML directory listing whose
# landing carries the exact product title and brand heading:
#
#   <title>LANserve</title>
#   <h1 class="brand-title">LANserve</h1>
#
# and loads /_static/style.css. Requiring the title and the brand heading
# together avoids matching a page that merely mentions LANserve in prose. The
# landing carries no release, so version extraction is a recorded gap; the
# companion CVE-2026-150702 rule is behavioural and does not need it.
##
Plugin.define do
  name "LANserve"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the LANserve directory-listing landing from its exact product title and brand heading. The landing carries no release, so version extraction is a gap."
  website "https://github.com/Dev-syphax/lanserve"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*LANserve\s*<\/title>)(?=.*class="brand-title">LANserve<)/mi,
      :name => "LANserve title and brand heading",
    },
  ]
end
