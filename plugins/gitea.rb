##
# Gitea fingerprint for the asset inventory and vulnerable-component matching.
#
# Gitea (go-gitea/gitea) is a self-hosted Git service. Its shipped landing page
# carries the exact author meta `Gitea - Git with a cup of tea` and, in the
# page footer, the vendor line `Powered by Gitea` (or a localized translation of
# it) followed by the running release (`Version: 28.4.0`). Current templates
# link that footer line to `https://about.gitea.com`; 1.18-1.20 link it to
# `https://gitea.io`. Requiring the author meta plus the English phrase or the
# vendor link keeps a blog post or another product that merely mentions Gitea
# out of the match, and keeps a Forgejo/Gogs fork that reuses the author meta
# but says `Powered by Forgejo`/`Powered by Gogs` out as well. The footer
# version label is localized too (for example `Versión:` or `版本:`), so the
# version is read from the label or the release token directly after the footer
# anchor, never inferred elsewhere.
##
author_meta = /<meta\s+(?=[^>]*\bname=["']author["'])(?=[^>]*\bcontent=["']Gitea - Git with a cup of tea["'])[^>]*>/i
english_vendor = /Powered by\s*Gitea/i
linked_vendor = /<a\b[^>]*\bhref=["']https?:\/\/(?:about\.gitea\.com|gitea\.io)(?:[\/?#][^"']*)?["'][^>]*>[^<>]{0,120}<\/a>/i
footer_anchor = /(?:Powered by\s*Gitea|<a\b[^>]*\bhref=["']https?:\/\/(?:about\.gitea\.com|gitea\.io)(?:[\/?#][^"']*)?["'][^>]*>[^<>]{0,120}<\/a>)/i
version_label = /(?:Različica|Versione|Versioni|Versioon|Versiune|เวอร์ชัน|Bersyon|Versija|Version|Versión|Versjon|Verzija|Верзија|අනුවාදය|Leagan|Versie|Versio|Versió|Versão|Verzia|Verzió|Wersja|Útgáfa|Έκδοση|Версия|Версія|ვერსია|Sürüm|Toleo|Versi|Verze|バージョン|גרסה|نسخه|版本|버전)/
footer_release = /#{footer_anchor.source}\s*(?:(?:<[^>]+>\s*){0,6}#{version_label.source}\s*:\s*(?:<[^>]+>\s*){0,2}|(?:<[^>]+>\s*){0,6})([0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z._-]+)?)/i

Plugin.define do
  name "Gitea"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Gitea, the self-hosted Git service, from its landing page author metadata and vendor footer, including localized footers linked to about.gitea.com or gitea.io, and extracts the release from the footer Version value."
  website "https://gitea.com"

  passive do
    m = []

    if @body =~ author_meta && (@body =~ english_vendor || @body =~ linked_vendor)
      m << { :name => "Gitea author meta and vendor footer" }

      if @body =~ footer_release
        m << { :name => "Gitea footer version", :version => $1 }
      end
    end

    m
  end
end
