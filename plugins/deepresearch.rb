Plugin.define do
  name "DeepResearch"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the DeepResearch agent web application bundled with Pydantic Deep, from its exact landing title plus the SPA session and config panels, and from the operator Basic challenge the patched 0.4.0 middleware returns. The landing and the challenge carry no release; the companion CVE rule is a behavioural missing-authentication check, so version extraction is a gap."
  website "https://github.com/vstorm-co/pydantic-deepagents"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*DeepResearch\s*<\/title>)(?=.*id=["']sessions-panel["'])(?=.*id=["']config-panel["'])/mi,
      :name => "DeepResearch landing title and SPA session/config panels",
    },
    {
      :search => "headers[www-authenticate]",
      :regexp => /realm=["']DeepResearch["']/i,
      :name => "DeepResearch operator Basic challenge",
    },
  ]
end
