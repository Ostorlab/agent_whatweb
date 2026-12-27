Plugin.define do
  name "Mouthful"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Mouthful, the self-hosted Disqus alternative, from its shipped admin-panel landing document. The server serves the Preact admin panel at /; its exact 'Mouthful Admin Panel' heading is product-specific, while the page title ('admin') and the manifest name are generic. The landing carries no release, so version extraction is a gap; the companion CVE rule reads /v1/admin/config and /v1/client/config itself."
  website "https://github.com/vkuznecovas/mouthful"

  matches [
    {
      :search => "body",
      :regexp => /<h1[^>]*>\s*Mouthful\s+Admin\s+Panel\s*<\/h1>/i,
      :name => "Mouthful admin panel heading",
    },
  ]
end
