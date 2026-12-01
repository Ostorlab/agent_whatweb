Plugin.define do
  name "PraisonAIUI"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the PraisonAIUI web application (the aiui Python package served by praisonai claw) from the two aiui bootstrap script identifiers in its landing document. The landing exposes no release; the CVE rule compares the prefixed and unprefixed session-list routes itself, so version extraction is a gap."
  website "https://github.com/MervinPraison/PraisonAI"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*id=["']aiui-canonical-url["'])(?=.*id=["']aiui-theme-bootstrap["'])/mi,
      :name => "aiui bootstrap script identifiers",
    },
  ]
end
