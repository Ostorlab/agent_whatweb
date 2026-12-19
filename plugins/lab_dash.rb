Plugin.define do
  name "Lab Dash"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Lab Dash, the self-hosted homelab dashboard, from its landing title plus a shipped frontend asset. The landing page exposes no release, so version extraction is a gap."
  website "https://github.com/AnthonyGress/lab-dash"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*Lab\s+Dash\s*<\/title>)(?=.*(?:gradient_logo\.png|manifest\.json))/mi,
      :name => "Lab Dash landing title and shipped frontend asset",
    },
  ]
end
