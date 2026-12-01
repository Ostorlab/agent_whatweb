##
# WP Rocket fingerprint for the asset inventory and vulnerable-component
# matching.
#
# WP Rocket is a commercial WordPress caching and performance plugin. Its
# front end adds a generator meta to the documents it optimizes, for anonymous
# visitors:
#
#   <meta name="generator" content="WP Rocket 3.24.1" data-wpr-features="..." />
#
# The release is WP_ROCKET_VERSION. The tag is emitted only when at least one
# WP Rocket feature left its marker in the document, and can be disabled or
# white-labelled, so it is an inventory signal rather than proof of the
# installed release.
#
# Every regex anchors on the full meta tag, so a page that only mentions the
# product name and a release in prose is not matched. The version-less match
# keeps the product in the inventory when a plugin has filtered the release.
##
Plugin.define do
  name "WP Rocket"
  authors [
    "Ostorlab",
  ]
  version "1.1"
  description "WP Rocket WordPress caching and performance plugin, identified from its front-end generator meta. Extracts the advertised release when present."
  website "https://wp-rocket.me/"

  matches [
    {
      :search => "body",
      :regexp => %r{<meta[^>]+name=["']generator["'][^>]+content=["']WP Rocket["'][^>]*data-wpr-features=}i,
      :name => "generator meta",
    },
    {
      :search => "body",
      :regexp => %r{<meta[^>]+name=["']generator["'][^>]+content=["']WP Rocket ([0-9]+\.[0-9]+(?:\.[0-9]+){0,2})["'][^>]*data-wpr-features=}i,
      :version => %r{<meta[^>]+name=["']generator["'][^>]+content=["']WP Rocket ([0-9]+\.[0-9]+(?:\.[0-9]+){0,2})["'][^>]*data-wpr-features=}i,
      :name => "generator meta with release",
    },
  ]
end
