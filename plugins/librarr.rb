##
# Librarr fingerprint for the asset inventory and vulnerable-component matching.
#
# Librarr (JeremiahM37/librarr) serves its public application landing from the
# embedded `web/index.html`, carrying:
#
#   <title>Librarr</title>
#   <script ... src="/static/react/librarr.js?v=..."></script>
#   <div id="root"></div>
#
# The exact title, shipped React bundle and SPA root container together
# identify the product; a page that only mentions Librarr or repeats its title
# does not match. The landing exposes no release (the version is in
# `/api/health`), so version extraction is a gap; the companion CVE-2026-163463
# check is behavioural and reads `/api/health` itself.
##
librarr_landing = /\A(?=.*<title>\s*Librarr\s*<\/title>)(?=.*\/static\/react\/librarr\.js)(?=.*<div\s+id\s*=\s*["']root["']\s*>\s*<\/div>)/mi

Plugin.define do
  name "Librarr"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Librarr, the self-hosted book, audiobook and manga manager, from its public application landing title, shipped React bundle and SPA root container. The landing exposes no release, so version extraction is a gap."
  website "https://github.com/JeremiahM37/librarr"

  matches [
    {
      :search => "body",
      :regexp => librarr_landing,
      :name => "Librarr application landing",
    },
  ]
end
