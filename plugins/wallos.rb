##
# Wallos fingerprint for the asset inventory and vulnerable-component matching.
#
# Wallos is a self-hosted subscription tracker (PHP/SQLite). Its login and
# registration pages are rendered from the same header template:
#
#   <meta name="apple-mobile-web-app-title" content="Wallos">
#   <title>Wallos - Subscription Tracker</title>
#   <link rel="stylesheet" href="styles/theme.css?v5.11.2">
#   <div class="auth-brand-text">...
#
# `includes/version.php` writes the release into the versioned theme asset on
# every rendered page. The exact title, application-name, theme asset and brand
# block are shipped by the product template; a title-only or documentation
# page does not carry all four. The release is extracted only from that
# versioned asset; the landing serves no separate version document.
#
# The Asteroid CVE-2026-156015 rule reads the same public page and then requests
# `db/wallos.db`; this plugin performs no extra request.
##
Plugin.define do
  name "Wallos"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Wallos, the self-hosted subscription tracker, from its exact title, application-name meta, versioned theme asset and authentication brand block. Extracts the release from the versioned theme asset."
  website "https://github.com/ellite/Wallos"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*Wallos - Subscription Tracker\s*<\/title>)(?=.*name=["']apple-mobile-web-app-title["'][^>]*content=["']Wallos["'])(?=.*styles\/theme\.css\?v[0-9])(?=.*auth-brand-text)/mi,
      :name => "Wallos title, application-name, theme asset and brand marker",
    },
    {
      :search => "body",
      :version => /\A(?=.*<title[^>]*>\s*Wallos - Subscription Tracker\s*<\/title>)(?=.*name=["']apple-mobile-web-app-title["'][^>]*content=["']Wallos["'])(?=.*styles\/theme\.css\?v[0-9])(?=.*auth-brand-text).*?styles\/theme\.css\?v?([0-9]+\.[0-9]+\.[0-9]+)/mi,
      :name => "Wallos release from the versioned theme asset",
    },
  ]
end
