Plugin.define do
  name "ChronoFrame"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies ChronoFrame, a self-hosted photo gallery built as a Nuxt application, from the server-rendered landing document. The Nuxt i18n configuration embeds the product-specific cookie key 'chronoframe-locale' on the onboarding and login documents, which is independent of the configurable application title. The landing carries no release, so version extraction is a gap; the companion CVE rule reads the public settings routes itself."
  website "https://github.com/HoshinoSuzumi/chronoframe"

  # The Nuxt i18n cookie key is embedded in the server-rendered configuration on
  # both the onboarding and login documents, so it survives a custom app title.
  matches [
    {
      :search => "body",
      :regexp => /["']?cookieKey["']?\s*:\s*["']chronoframe-locale["']/i,
      :name => "ChronoFrame locale cookie key",
    },
  ]
end
