##
# Daily Stock Analysis (ZhuLinsen/daily_stock_analysis) fingerprint for the
# asset inventory and vulnerable-component matching.
#
# The shipped web UI is a Vite single-page application whose built
# static/index.html keeps the upstream title and inline theme bootstrap:
#
#   <title>dsa-web</title>
#   const storageKey = 'theme';
#   <div id="root"></div>
#
# Requiring all three markers together identifies the product landing without
# matching a generic Vite/React page that happens to reuse one of them. The
# landing carries no release, so no version is extracted.
#
# This is product inventory only, not confirmation of the SPA-fallback
# traversal (CVE-2026-158949), which is a separate detector.
##
Plugin.define do
  name "Daily Stock Analysis"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the Daily Stock Analysis web UI from the dsa-web title, its inline theme bootstrap and the React root mount point."
  website "https://github.com/ZhuLinsen/daily_stock_analysis"

  matches [
    {
      :search => "body",
      # The shipped Vite build emits the inline theme bootstrap before the
      # title and the React mount point; the bounded gaps keep the pattern
      # linear on a large page and the three markers must all be present.
      :regexp => /const storageKey = 'theme';[\s\S]{0,2048}<title>\s*dsa-web\s*<\/title>[\s\S]{0,2048}id="root"/,
      :name => "Daily Stock Analysis web UI",
    },
  ]
end
