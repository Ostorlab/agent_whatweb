##
# Magic fingerprint for the asset inventory and vulnerable-component matching.
#
# Magic (polterguy/magic, "Ainiro Magic") is a Hyperlambda low-code platform
# whose dashboard is a React SPA. The frontend landing is rendered from the
# shipped `frontend/index.html`, which carries the product title and the SPA
# root container:
#
#   <title>Magic Dashboard</title>
#   <div id="root"></div>
#
# The backend origin itself answers a bare 404 at "/", so a backend-only
# deployment is not identified by this landing check. The landing exposes no
# release; the companion CVE-2026-162879 check is behavioural and does not
# depend on a version.
##
Plugin.define do
  name "Magic"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the Magic (Ainiro Magic) Hyperlambda low-code platform from its dashboard landing title and SPA root container. The landing exposes no release, so version extraction is a gap."
  website "https://github.com/polterguy/magic"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title>\s*Magic Dashboard\s*<\/title>)(?=.*<div\s+id\s*=\s*["']root["']\s*>\s*<\/div>)/mi,
      :name => "Magic dashboard landing",
    },
  ]
end
