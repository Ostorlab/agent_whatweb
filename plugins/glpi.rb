Plugin.define do
  name "GLPI"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies GLPI, the open-source IT asset management and helpdesk platform, from the real GLPI - Authentication landing title plus the glpi:csrf_token meta tag or the GLPI 9.5 login form/logo markers. The landing does not expose a release, so version extraction is a gap and the companion CVE rule is behavioural."
  website "https://glpi-project.org"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*GLPI - Authentication\s*<\/title>)(?:(?=.*<meta[^>]+property=["']glpi:csrf_token["'])|(?=.*<form[^>]*action=["'][^"']*\/front\/login\.php["'])(?=.*(?:pics\/login_logo_glpi\.png|front\/lostpassword\.php)))/mi,
      :name => "GLPI authentication title and landing markers",
    },
  ]
end
