Plugin.define do
  name "Snipe-IT"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Snipe-IT, an open-source IT asset management application, from its unauthenticated login document: the window.snipeit bootstrap object together with the bundled /css/dist/all.css asset. The login page does not expose a release, so version extraction is a gap and the CVE-2026-156125 rule reads the login behaviour itself."
  website "https://snipeitapp.com"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=[\s\S]*window\.snipeit\s*=)(?=[\s\S]*\/css\/dist\/all\.css)/i,
      :name => "window.snipeit bootstrap object and /css/dist/all.css asset",
    },
  ]
end
