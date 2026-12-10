##
# KiwiFS fingerprint for the asset inventory and vulnerable-component
# matching.
#
# KiwiFS is a markdown knowledge base served by a single Go binary. Its web
# landing is a small single-page document with the exact product title and an
# inline theme bootstrap that reads the product-namespaced localStorage key:
#
#   <title>KiwiFS</title>
#   const t = localStorage.getItem("kiwifs-theme");
#
# Both markers ship in the landing response at default aggression. The landing
# carries no release, so version extraction is a gap; the companion
# CVE-2026-149209 rule reads the behaviour itself.
##
Plugin.define do
  name "KiwiFS"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies KiwiFS, a markdown knowledge base, from the exact landing title and the inline kiwifs-theme localStorage key. The landing carries no release, so version extraction is a gap."
  website "https://github.com/kiwifs/kiwifs"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*KiwiFS\s*<\/title>)(?=.*localStorage\.getItem\(\s*["']kiwifs-theme["']\s*\))/mi,
      :name => "KiwiFS landing title and theme storage key",
    },
  ]
end
