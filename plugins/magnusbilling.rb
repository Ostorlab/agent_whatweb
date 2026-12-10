##
# MagnusBilling fingerprint for the asset inventory and vulnerable-component
# matching.
#
# MagnusBilling (magnussolution/magnusbilling) serves its ExtJS single-page
# application from the web root.  The shipped `index.html` carries the exact
# product title `MagnusBilling` together with the application's static assets
# (`resources/init.css`, `resources/images/logo.ico`) and the `name-system`
# placeholder.  Those markers do not appear together on a generic billing or
# ExtJS console.
#
# The landing does not name an application release, so the plugin does not
# extract a version.  The companion CVE-2026-83804 rule reads the public
# `call0800Web` response behaviour itself.
##
Plugin.define do
  name "MagnusBilling"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies MagnusBilling, the open-source VoIP billing and management platform, from its single-page landing: the exact MagnusBilling title together with the shipped resources/init.css or resources/images/logo.ico asset. The landing carries no application release, so version extraction is a gap."
  website "https://github.com/magnussolution/magnusbilling"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=[\s\S]*<title[^>]*>\s*MagnusBilling\s*<\/title>)(?=[\s\S]*resources\/(?:init\.css|images\/logo\.ico))/i,
      :name => "MagnusBilling title and shipped resource",
    },
    {
      :search => "body",
      :regexp => /\A(?=[\s\S]*<title[^>]*>\s*MagnusBilling\s*<\/title>)(?=[\s\S]*id=["']name-system["'])/i,
      :name => "MagnusBilling title and loading shell",
    },
  ]
end
