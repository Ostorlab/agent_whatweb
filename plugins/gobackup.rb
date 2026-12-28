##
# GoBackup fingerprint for the asset inventory and vulnerable-component
# matching.
#
# The shipped web UI landing is a small single-page shell:
#
#   <!DOCTYPE html>
#   <html lang="en">
#   <head>
#     <meta charset="UTF-8" />
#     <title>GoBackup WebUI</title>
#     <script type="module" crossorigin src="/assets/index-<hash>.js"></script>
#   ...
#   <body>
#     <div id="root"></div>
#   </body>
#
# The exact "GoBackup WebUI" title together with the SPA mount keeps unrelated
# backup tools and documentation pages out of this fingerprint. The landing
# does not expose a release, so no version is inferred; the Asteroid
# CVE-2026-160854 rule reads the `/status` release and the `/api/list`
# behaviour itself.
##
gobackup_landing = /(?:<title[^>]*>\s*GoBackup WebUI\s*<\/title>.{0,16384}?<div\s+id=["']root["'])|(?:<div\s+id=["']root["'].{0,16384}?<title[^>]*>\s*GoBackup WebUI\s*<\/title>)/im

Plugin.define do
  name "GoBackup"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies GoBackup from its shipped 'GoBackup WebUI' landing title and SPA root element. The landing does not expose a release."
  website "https://github.com/gobackup/gobackup"

  matches [
    {
      :search => "body",
      :regexp => gobackup_landing,
      :name => "GoBackup WebUI landing",
    },
  ]
end
