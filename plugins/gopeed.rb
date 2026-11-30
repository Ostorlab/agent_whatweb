Plugin.define do
  name "Gopeed"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Gopeed, the open-source download manager, from its web landing document. The exact title, the 'A modern download manager.' description and the Flutter web loader are shipped by the official web build; the landing carries no release, so version extraction is a gap and the companion CVE rule reads /api/v1/info itself."
  website "https://github.com/GopeedLab/gopeed"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*Gopeed\s*<\/title>)(?=.*<meta[^>]+name=["']description["'][^>]+content=["']A modern download manager\.)(?=.*flutter_bootstrap\.js)/mi,
      :name => "Gopeed web landing title, description and loader",
    },
  ]
end
