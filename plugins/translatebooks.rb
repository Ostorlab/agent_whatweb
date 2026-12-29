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
##
Plugin.define do
  name "TranslateBooksWithLLMs"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies TranslateBooksWithLLMs, the self-hosted book-translation web UI, from its exact landing title and bundled TBL logo, and extracts the release from window.__APP_VERSION__. The release is what vulnerable-component matching needs for CVE-2026-160959."
  website "https://github.com/hydropix/TranslateBooksWithLLMs"

  matches [
    {
      :search => "body",
      :regexp => /<title[^>]*>\s*Translate Books with LLMs\s*<\/title>.*?TBL-Logo-alpha\.png/mi,
      :name => "TranslateBooksWithLLMs title and logo",
    },
    {
      :search => "body",
      :version => /<title[^>]*>\s*Translate Books with LLMs\s*<\/title>.*?TBL-Logo-alpha\.png.*?window\.__APP_VERSION__\s*=\s*"(\d+(?:\.\d+){1,3}(?:[-+][0-9A-Za-z.\-]+)?)"/mi,
      :name => "TranslateBooksWithLLMs landing release",
    },
  ]
end
