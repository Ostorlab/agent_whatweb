Plugin.define do
  name "Ycode"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Ycode, the visual website builder, from the generator meta and the 'Made in Ycode' HTML comment it writes into served pages. The landing carries no release, so version extraction is a gap; the companion CVE rule reads the builder API behaviour itself."
  website "https://ycode.com"

  matches [
    {
      :search => "body",
      :regexp => /<meta name="generator" content="Ycode"\s*\/?>/i,
      :name => "Ycode generator",
    },
    {
      :search => "body",
      :regexp => /<!--\s*Made in Ycode\b/i,
      :name => "Made in Ycode comment",
    },
  ]
end
