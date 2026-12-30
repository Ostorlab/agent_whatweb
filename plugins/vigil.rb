##
# Vigil fingerprint for the asset inventory and vulnerable-component matching.
#
# Vigil is a microservices status page. Its public landing carries a footer
# that links to the upstream project and its own static-asset references:
#
#   <link rel="stylesheet" href="/assets/stylesheets/common.css?v=1.29.1" />
#   <p class="font-sans-regular">This status page is powered by
#     <a href="https://github.com/valeriansaliou/vigil">Vigil</a>.</p>
#
# The page title is operator-configurable, so it is not used. Requiring the
# `powered by` footer together with the upstream repository link and an
# `/assets/stylesheets/` reference keeps documentation pages and generic
# status pages out of this fingerprint. The release is taken only from the
# asset query string (`?v=1.29.1`); a page without it is still identified but
# no version is reported.
##
vigil_footer = %q{powered by}
vigil_repository = %q{https://github\.com/valeriansaliou/vigil}
vigil_asset = %q{/assets/stylesheets/}
vigil_landing = /\A(?=.*#{vigil_footer})(?=.*#{vigil_repository})(?=.*#{vigil_asset})/mi
vigil_release = /\A(?=.*#{vigil_footer})(?=.*#{vigil_repository})(?=.*\/assets\/(?:stylesheets|javascripts)\/[^"'?\s]+\?v=([0-9][0-9A-Za-z._-]*))/mi

Plugin.define do
  name "Vigil"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Vigil, the microservices status page, from its shipped powered-by footer and static-asset references and reads the release from the asset query string."
  website "https://github.com/valeriansaliou/vigil"

  matches [
    {
      :search => "body",
      :regexp => vigil_landing,
      :name => "Vigil status-page footer",
    },
    {
      :search => "body",
      :version => vigil_release,
      :name => "Vigil asset release",
    },
  ]
end
