Plugin.define do
  name "Agenta"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Agenta, an open-source LLM and agent application platform, from its landing document: the default Agenta document title together with the Agenta og:site_name marker. The landing carries no release, so version extraction is a gap and the CVE rule reads the administrator middleware itself."
  website "https://agenta.ai"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*Agenta\s*<\/title>)(?=.*(?:og:site_name[^>]*?content\s*=\s*["']Agenta["']|content\s*=\s*["']Agenta["'][^>]*?og:site_name))/mi,
      :name => "Agenta document title and og:site_name marker",
    },
  ]
end
