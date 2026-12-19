##
# IFM (Improved File Manager) fingerprint for the asset inventory and
# vulnerable-component matching.
#
# IFM is a single-file PHP file manager. The compiled application serves one
# large landing document whose title is the product name and whose mount point
# is the empty ``id="ifm"`` element. The landing carries no release, so version
# extraction is a gap and the companion CVE-2026-32855 rule proves the
# remoteUpload URL-parsing SSRF by behaviour.
##
Plugin.define do
  name "IFM"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies IFM (Improved File Manager), the single-file PHP file manager, from its landing title and the id=\"ifm\" mount element. The landing carries no release, so version extraction is a gap."
  website "https://github.com/misterunknown/ifm"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*IFM\s*-\s*improved\s+file\s+manager\s*<\/title>)(?=.*<div\s+id=["']ifm["'])/mi,
      :name => "IFM landing title and mount element",
    },
  ]
end
