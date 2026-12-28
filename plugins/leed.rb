##
# LeedRSS Leed (Light Feed) fingerprint for the asset inventory and
# vulnerable-component matching.
#
# Leed's shipped marigolds header renders
#
#   <meta name="description" content="Agrégateur de flux RSS Leed">
#   <h1 class="logo" id="title"><a href="./">L<i>eed</i></a>
#     <div class="versionBloc">1.16.0&nbsp;stable</div></h1>
#
# The logo splits the product name with <i>, so a plain "Leed" title match is
# too weak: other readers and documentation pages mention Leed without being
# it. Every match below requires the exact description metadata together with
# the logo block, in either order; the version entry adds the authoritative
# release from the versionBloc without inferring one.
##
description_marker = /<meta\b(?=[^>]*\bname=["']description["'])(?=[^>]*\bcontent=["']Agrégateur de flux RSS Leed["'])[^>]*>/i

landing_marker = /<h1\b[^>]*\bclass=["'][^"']*\blogo\b[^"']*["'][^>]*>[\s\S]{0,2000}?<a\b[^>]*>\s*L<i>eed<\/i>\s*<\/a>/i

product_pair = /(?:#{description_marker.source}[\s\S]{0,8000}?#{landing_marker.source}|#{landing_marker.source}[\s\S]{0,8000}?#{description_marker.source})/i

version_marker = /(?:#{description_marker.source}[\s\S]{0,8000}?#{landing_marker.source}|#{landing_marker.source}[\s\S]{0,8000}?#{description_marker.source})[\s\S]{0,4000}?<div\b[^>]*\bclass=["'][^"']*\bversionBloc\b[^"']*["'][^>]*>\s*([0-9]+(?:\.[0-9]+)+)/i

Plugin.define do
  name "Leed"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the LeedRSS Leed (Light Feed) RSS/Atom aggregator from its shipped landing description metadata and logo/version block, and extracts the release from the version block."
  website "https://github.com/LeedRSS/Leed"

  matches [
    {
      :search => "body",
      :regexp => product_pair,
      :name => "Leed landing description and logo",
    },
    {
      :search => "body",
      :version => version_marker,
      :name => "Leed version block paired with the landing markers",
    },
  ]
end
