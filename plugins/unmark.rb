##
# Unmark fingerprint for the asset inventory and vulnerable-component
# matching.
#
# The shipped logged-out landing page names the product in its title and loads
# its stylesheet with the release in the asset query:
#
#   <title>Unmark - The to do app for bookmarks.</title>
#   <link rel="stylesheet" href="/assets/css/unmark.css?v=2026.1" />
#
# The exact product title keeps generic bookmark managers, documentation pages
# and other "Unmark" branding out of this fingerprint. The release is read only
# from the authoritative `unmark.css?v=` asset query; the 2026.2 build serves
# it the same way, so vulnerable and fixed deployments both fingerprint.
##
Plugin.define do
  name "Unmark"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the Unmark bookmark manager from its shipped landing title, extracting the release from the unmark.css asset query when present."
  website "https://github.com/cdevroe/unmark"

  unmark_title = /<title[^>]*>\s*Unmark\s*[-–—:]\s*The\s+to\s*do\s+app\s+for\s+bookmarks\.?\s*<\/title>/i

  matches [
    {
      :search => "body",
      :regexp => unmark_title,
      :name => "Unmark landing title",
    },
    {
      :version => /#{unmark_title.source}.{0,16384}?\/assets\/css\/unmark\.css\?v=([0-9]{4}\.[0-9]+)/im,
      :offset => 0,
      :name => "Unmark advertised release",
    },
  ]
end
