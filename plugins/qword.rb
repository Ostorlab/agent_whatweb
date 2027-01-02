##
# Qword web-editor fingerprint for the asset inventory and vulnerable-component
# matching.
#
# The package ships a standalone editor server whose landing document carries:
#
#   <title>Dword</title> (or <title>Qword</title> in a release that corrects the title)
#   <script src="/qword/qword.js"></script>
#
# The title and editor script path must belong to the same package: Qword's
# shipped `Dword` title (or `Qword` after upstream corrects it) and
# `/qword/qword.js` are both required, so a title-only page, a script-only page,
# and a page combining a title from one package with another package's script
# are not matched. The landing carries no release, so version extraction is a
# recorded gap; the companion CVE detector reads its own evidence.
##
qword_landing = /\A(?=.*<title[^<>]*>\s*(?:Dword|Qword)\s*<\/title>)(?=.*<script[^<>]*\bsrc\s*=\s*["'][^"'<>]*\/qword\/qword\.js["'])/mi

Plugin.define do
  name "Qword"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the Qword CloudCmd web editor from its shipped standalone landing title and editor script path. The landing carries no release; version extraction is a gap."
  website "https://github.com/cloudcmd/qword"

  matches [
    {
      :search => "body",
      :regexp => qword_landing,
      :name => "Qword landing title and editor script",
    },
  ]
end
