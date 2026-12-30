##
# Microweber fingerprint for the asset inventory and vulnerable-component
# matching.
#
# Microweber is a PHP CMS whose public landing exposes:
#
#   <meta name="generator" content="Microweber" />
#   <script src="/apijs_combined?mwv=2.0.21"></script>
#   <script src="/userfiles/cache/livewire/2.0.21/livewire/livewire.js"></script>
#   Powered by <a href="https://microweber.com">Microweber</a> ... Make Web
#
# The generator tag is authoritative for the product (its value follows the
# site's brand name, so the shipped footer and core asset paths are accepted
# too). The release is read only from the shipped `mwv` asset query and the
# versioned livewire cache path; a landing without either is still identified
# but no version is reported.
##
microweber_generator = /<meta\b[^>]*\bname\s*=\s*["']generator["'][^>]*\bcontent\s*=\s*["']Microweber\b[^>]*>/i
microweber_generator_rev = /<meta\b[^>]*\bcontent\s*=\s*["']Microweber\b[^>]*\bname\s*=\s*["']generator["'][^>]*>/i
microweber_footer = /\A(?=.*Powered\s+by\s*<a[^>]+href=["']https?:\/\/(?:www\.)?microweber\.com[^>]*>\s*Microweber)(?=.*Make\s+Web)/mi
microweber_asset = /\A(?=.*userfiles\/modules\/microweber\/)(?=.*(?:apijs_combined\?mwv=|userfiles\/cache\/livewire\/[0-9]+\.[0-9]+\.[0-9]+\/(?:livewire\/)?livewire\.js))/mi
microweber_product = /(?=.*(?:userfiles\/modules\/microweber\/|name\s*=\s*["']generator["'][^>]*content\s*=\s*["']Microweber|content\s*=\s*["']Microweber[^>]*name\s*=\s*["']generator|Powered\s+by\s*<a[^>]+href=["']https?:\/\/(?:www\.)?microweber\.com[^>]*>\s*Microweber))/mi
microweber_mwv_release = /\A#{microweber_product.source}(?=.*apijs_combined\?mwv=([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}))/mi
microweber_livewire_release = /\A(?!.*apijs_combined\?mwv=)#{microweber_product.source}(?=.*userfiles\/cache\/livewire\/([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\/)/mi

Plugin.define do
  name "Microweber"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Microweber, the PHP CMS, from its generator meta tag, shipped powered-by footer or core asset paths, and reads the release from the mwv asset query or versioned livewire cache path."
  website "https://microweber.com"

  matches [
    {
      :search => "body",
      :regexp => microweber_generator,
      :name => "Microweber generator meta",
    },
    {
      :search => "body",
      :regexp => microweber_generator_rev,
      :name => "Microweber generator meta (content first)",
    },
    {
      :search => "body",
      :regexp => microweber_footer,
      :name => "Microweber powered-by footer",
    },
    {
      :search => "body",
      :regexp => microweber_asset,
      :name => "Microweber core asset",
    },
    {
      :search => "body",
      :version => microweber_mwv_release,
      :name => "Microweber release (mwv)",
    },
    {
      :search => "body",
      :version => microweber_livewire_release,
      :name => "Microweber release (livewire)",
    },
  ]
end
