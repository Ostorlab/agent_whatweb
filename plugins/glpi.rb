Plugin.define do
  name "GLPI"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies GLPI, the open-source IT asset management and helpdesk platform, from the exact Authentication landing title and the glpi:csrf_token meta tag. The landing does not expose a release, so version extraction is a gap and the companion CVE rule is behavioural."
  website "https://glpi-project.org"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*Authentication - GLPI\s*<\/title>)(?=.*<meta[^>]+property=["']glpi:csrf_token["'])/mi,
      :name => "GLPI authentication title and csrf meta",
    },
  ]
end
