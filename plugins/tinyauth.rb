Plugin.define do
  name "Tinyauth"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Tinyauth, a small self-hosted authentication and authorization server, from its public application shell. The exact title, the apple-mobile-web-app-title meta tag and the shipped /site.webmanifest link are product-specific; the landing carries no release, so version extraction is a gap and the companion CVE rule reads /api/auth/nginx behaviour itself."
  website "https://github.com/tinyauthapp/tinyauth"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*Tinyauth\s*<\/title>)(?=.*<meta[^>]+(?:name=["']apple-mobile-web-app-title["'][^>]+content=["']Tinyauth["']|content=["']Tinyauth["'][^>]+name=["']apple-mobile-web-app-title["']))(?=.*<link[^>]+(?:rel=["']manifest["'][^>]+href=["']\/site\.webmanifest["']|href=["']\/site\.webmanifest["'][^>]+rel=["']manifest["']))/mi,
      :name => "Tinyauth application shell title, apple title and manifest",
    },
  ]
end
