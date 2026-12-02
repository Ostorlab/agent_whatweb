##
# changedetection.io fingerprint for the asset inventory and vulnerable-component
# matching.
#
# changedetection.io is an open-source website-change monitor. Its landing
# redirects anonymous visitors to the login document, which carries the exact
# "Change Detection" title and the shipped `cdio-logo` element. The login
# document does not expose a release, so version extraction is a gap; the
# companion CVE-2026-140123 rule reads the static-content behaviour itself.
##
Plugin.define do
  name "changedetection.io"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies changedetection.io from its login document (exact 'Change Detection' title and the cdio-logo element). The landing carries no release, so version extraction is a gap."
  website "https://changedetection.io/"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*Change Detection)(?=.*id=["']cdio-logo["'])/mi,
      :name => "Change Detection login document",
    },
  ]
end
