##
# TranslateBooksWithLLMs fingerprint for the asset inventory and
# vulnerable-component matching.
#
# TranslateBooksWithLLMs (hydropix/TranslateBooksWithLLMs) is a self-hosted
# Flask web UI for translating books with a local or cloud LLM. Its landing is
# the product's own template: the exact title "Translate Books with LLMs", the
# bundled `/static/TBL-Logo-alpha.png` icon, and the release handed to the SPA
# as `window.__APP_VERSION__`. The landing carries the release, so the plugin
# extracts it; the CVE-2026-160959 rule reads the same release from
# `/api/health`.
#
# The product title and logo may appear in either order, with the release
# before, after, or between them. The title, logo and version patterns are each
# defined once and interpolated with bounded windows so every ordering is
# covered without drift or unbounded backtracking; separate version matchers
# keep the product matched when a template omits the version handoff.
##
Plugin.define do
  name "TranslateBooksWithLLMs"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies TranslateBooksWithLLMs, the self-hosted book-translation web UI, from its exact landing title and bundled TBL logo, and extracts the release from window.__APP_VERSION__. The release is what vulnerable-component matching needs for CVE-2026-160959."
  website "https://github.com/hydropix/TranslateBooksWithLLMs"

  translatebooks_title = /<title[^>]*>\s*Translate Books with LLMs\s*<\/title>/i
  translatebooks_logo = /TBL-Logo-alpha\.png/i
  translatebooks_markers = /(?:#{translatebooks_title.source}[\s\S]{0,2000}?#{translatebooks_logo.source}|#{translatebooks_logo.source}[\s\S]{0,2000}?#{translatebooks_title.source})/i
  translatebooks_version = /window\.__APP_VERSION__\s*=\s*["'](\d+(?:\.\d+){1,3}(?:[-+][0-9A-Za-z.\-]+)?)["']/i

  matches [
    {
      :search => "body",
      :regexp => translatebooks_markers,
      :name => "TranslateBooksWithLLMs title and logo",
    },
    {
      :search => "body",
      :version => /#{translatebooks_markers.source}[\s\S]{0,2000}?#{translatebooks_version.source}/i,
      :name => "TranslateBooksWithLLMs landing release",
    },
    {
      :search => "body",
      :version => /#{translatebooks_version.source}[\s\S]{0,4000}?#{translatebooks_markers.source}/i,
      :name => "TranslateBooksWithLLMs release before the markers",
    },
    {
      :search => "body",
      :version => /#{translatebooks_title.source}[\s\S]{0,2000}?#{translatebooks_version.source}[\s\S]{0,2000}?#{translatebooks_logo.source}/i,
      :name => "TranslateBooksWithLLMs release between the title and logo",
    },
    {
      :search => "body",
      :version => /#{translatebooks_logo.source}[\s\S]{0,2000}?#{translatebooks_version.source}[\s\S]{0,2000}?#{translatebooks_title.source}/i,
      :name => "TranslateBooksWithLLMs release between the logo and title",
    },
  ]
end
