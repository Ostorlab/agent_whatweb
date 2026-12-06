Plugin.define do
  name "FacturaScripts"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies FacturaScripts, the open-source accounting, invoicing and CRM application, from the generator meta tag that both its installer and login pages carry. The installer navbar also exposes the release, which is extracted when present; an installed login page carries no release, so version extraction is a recorded gap for those deployments."
  website "https://facturascripts.com"

  matches [
    {
      :search => "body",
      :regexp => /<meta[^>]+name=["']generator["'][^>]+content=["']FacturaScripts["']/i,
      :name => "FacturaScripts generator meta",
    },
    {
      :search => "body",
      :regexp => /\A(?=.*<meta[^>]+name=["']generator["'][^>]+content=["']FacturaScripts["']).*?\bFacturaScripts\s+(\d{4}\.\d+(?:\.\d+)?)\b/mi,
      :version => /\A(?=.*<meta[^>]+name=["']generator["'][^>]+content=["']FacturaScripts["']).*?\bFacturaScripts\s+(\d{4}\.\d+(?:\.\d+)?)\b/mi,
      :name => "FacturaScripts release",
    },
  ]
end
