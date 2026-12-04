##
# Calibre-Web fingerprint for the asset inventory and vulnerable-component
# matching.
#
# Calibre-Web (janeczku/calibre-web) is the Flask e-book catalog front end,
# distinct from the Calibre content server matched by calibre.rb. Its landing
# and login documents render the configured instance name in both the HTML
# title (`<instance> | <page>`) and the navigation bar brand. With the default
# configuration that name is "Calibre-Web". The documents carry no release, so
# version extraction is a gap; the companion CVE-2026-142260 rule reads the
# /ajax/book behaviour itself.
#
# A deployment whose administrator renamed the instance (config_calibre_web_title)
# changes both markers and is not identified from the landing alone; that is a
# recorded fingerprint gap.
##
Plugin.define do
  name "Calibre-Web"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Calibre-Web, the Flask e-book catalog front end, from its landing or login document: the Calibre-Web title prefix or the Calibre-Web navigation-bar brand. The pages carry no release, so version extraction is a gap."
  website "https://github.com/janeczku/calibre-web"

  matches [
    {
      :search => "body",
      :regexp => /<title[^>]*>\s*Calibre-Web\s*\|/i,
      :name => "Calibre-Web title",
    },
    {
      :search => "body",
      :regexp => /class=["'][^"']*navbar-brand[^"']*["'][^>]*>\s*Calibre-Web\s*</i,
      :name => "Calibre-Web navigation brand",
    },
  ]
end
