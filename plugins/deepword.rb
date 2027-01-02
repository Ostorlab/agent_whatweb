##
# Deepword web-editor fingerprint for the asset inventory and vulnerable-component
# matching.
#
# The package ships a standalone editor server whose landing document carries:
#
#   <title>Deepword</title>
#   <script src="/deepword/deepword.js"></script>
#
# The title and editor script path must belong to the same package: both are
# required, so a title-only page, a script-only page, and a page combining a
# title from one package with another package's script are not matched. The
# landing carries no release, so version extraction is a recorded gap; the
# companion CVE detector reads its own evidence.
##
deepword_landing = /\A(?=.*<title[^<>]*>\s*Deepword\s*<\/title>)(?=.*<script[^<>]*\bsrc\s*=\s*["'][^"'<>]*\/deepword\/deepword\.js["'])/mi

Plugin.define do
  name "Deepword"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the Deepword CloudCmd web editor from its shipped standalone landing title and editor script path. The landing carries no release; version extraction is a gap."
  website "https://github.com/cloudcmd/deepword"

  matches [
    {
      :search => "body",
      :regexp => deepword_landing,
      :name => "Deepword landing title and editor script",
    },
  ]
end
