Plugin.define do
  name "Vite"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies a network-exposed Vite development server from the /@vite/client module that Vite injects into the HTML it serves. The landing carries no release, so version extraction is a gap; the companion CVE-2026-140097 rule is behavioural and reads the dev-server module itself."
  website "https://vite.dev"

  matches [
    {
      :search => "body",
      :regexp => /<script(?=[^>]*\stype=["']module["'])(?=[^>]*\ssrc=["'][^"']*\/@vite\/client["'])[^>]*>/i,
      :name => "Vite dev-server client module",
    },
  ]
end
