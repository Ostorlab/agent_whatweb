##
# Xnote fingerprint for the asset inventory and vulnerable-component matching.
#
# Xnote (xupingmao/xnote) serves its public notes landing at `/note/public`
# (the root redirects there) with a server-rendered HTML page carrying:
#
#   <title>Xnote</title>
#   <script src="/_static/js/app.build.js?ts=..."></script>
#   xnote.config.serverHome = "";
#
# The exact product title, shipped application bundle and `xnote.config`
# runtime assignment together identify the product; a page that only mentions
# Xnote or repeats its title does not match. The landing exposes no release
# (the version is only in `config/version.txt`), so version extraction is a
# gap; the companion CVE-2026-162407 check is behavioural and does not depend
# on a version.
##
xnote_landing = /\A(?=.*<title>\s*Xnote\s*<\/title>)(?=.*\/_static\/js\/app\.build\.js)(?=.*xnote\.config\.)/mi

Plugin.define do
  name "Xnote"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Xnote, the personal knowledge base and file manager, from its public notes landing title, shipped app.build.js bundle and xnote.config runtime assignments. The landing exposes no release, so version extraction is a gap."
  website "https://github.com/xupingmao/xnote"

  matches [
    {
      :search => "body",
      :regexp => xnote_landing,
      :name => "Xnote public landing",
    },
  ]
end
