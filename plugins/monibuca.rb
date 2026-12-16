##
# Monibuca fingerprint for the asset inventory and vulnerable-component
# matching.
#
# Monibuca (m7s) is a Go media server. Its built-in HTTP handler answers an
# unknown path with a plain-text landing that starts with the requested path
# (`visit:/`) followed by the exact engine banner and the list of enabled
# plugins. The released v5.1.6 binary renders:
#
#   visit:/
#   Monibuca Engine v5.0.0 StartTime:...
#   Plugin LogRotate Version:dev
#   Plugin HLS Version:dev
#
# The engine line always reports v5.0.0 in the v5.1.6 release, so it is not an
# application release and version extraction is a gap; the CVE-2026-154382 rule
# reads the LogRotate routes itself.
##
Plugin.define do
  name "Monibuca"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the Monibuca media server from its plain-text visit landing: the requested path line followed by the Monibuca Engine banner. The banner reports a fixed engine version, so version extraction is a gap."
  website "https://monibuca.com/"

  matches [
    {
      :search => "body",
      :regexp => /\Avisit:[^\r\n]*\r?\nMonibuca Engine\b/,
      :name => "Monibuca visit landing and engine banner",
    },
  ]
end
