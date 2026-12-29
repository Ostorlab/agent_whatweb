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
# The product title and logo may appear in either order. The release is read
# from the bounded region after them, or before them; both directions use a
# separate version matcher so the product is still matched when a template
# omits the version handoff.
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
      :regexp => /(?:<title[^>]*>\s*Translate Books with LLMs\s*<\/title>[\s\S]{0,2000}?TBL-Logo-alpha\.png|TBL-Logo-alpha\.png[\s\S]{0,2000}?<title[^>]*>\s*Translate Books with LLMs\s*<\/title>)/i,
      :name => "TranslateBooksWithLLMs title and logo",
    },
    {
      :search => "body",
      :version => /(?:<title[^>]*>\s*Translate Books with LLMs\s*<\/title>[\s\S]{0,2000}?TBL-Logo-alpha\.png|TBL-Logo-alpha\.png[\s\S]{0,2000}?<title[^>]*>\s*Translate Books with LLMs\s*<\/title>)[\s\S]{0,2000}?window\.__APP_VERSION__\s*=\s*"(\d+(?:\.\d+){1,3}(?:[-+][0-9A-Za-z.\-]+)?)"/i,
      :name => "TranslateBooksWithLLMs landing release",
    },
    {
      :search => "body",
      :version => /window\.__APP_VERSION__\s*=\s*"(\d+(?:\.\d+){1,3}(?:[-+][0-9A-Za-z.\-]+)?)"[\s\S]{0,4000}?(?:<title[^>]*>\s*Translate Books with LLMs\s*<\/title>[\s\S]{0,2000}?TBL-Logo-alpha\.png|TBL-Logo-alpha\.png[\s\S]{0,2000}?<title[^>]*>\s*Translate Books with LLMs\s*<\/title>)/i,
      :name => "TranslateBooksWithLLMs release before the markers",
    },
  ]
end
