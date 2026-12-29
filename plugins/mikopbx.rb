##
# MikoPBX fingerprint for the asset inventory and vulnerable-component
# matching.
#
# The shipped administration login page identifies the product with the
# `login-logo` image that references the product logo:
#
#   <img class="ui image" src="/admin-cabinet/assets/img/logo-mikopbx.svg" id="login-logo"/>
#
# The page's layout script also carries the release:
#
#   var globalPBXVersion = '2026.11.1';
#
# Requiring both the `login-logo` element and the `logo-mikopbx.svg` asset keeps
# unrelated login pages and documentation pages that merely mention the logo
# out of this fingerprint. The release is taken only from the page's
# `globalPBXVersion` value; a page without it is still identified but no
# version is reported.
##
mikopbx_login_image = %q{<img[^>]*(?:src=["'][^"']*logo-mikopbx\.svg["'][^>]*id=["']login-logo["']|id=["']login-logo["'][^>]*src=["'][^"']*logo-mikopbx\.svg["'])}
mikopbx_login = /#{mikopbx_login_image}/im
# Both markers are independent: a lookahead finds each anywhere in the body,
# so the script may appear before or after the image and no distance window is
# needed. The image requirement keeps this release match from firing alone.
mikopbx_login_version = /\A(?=.*#{mikopbx_login_image})(?=.*globalPBXVersion\s*=\s*['"]([0-9]{4}\.[0-9A-Za-z._-]+)['"])/mi

Plugin.define do
  name "MikoPBX"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies MikoPBX from its shipped administration login page (the login-logo image with the product logo) and reads the release from globalPBXVersion."
  website "https://www.mikopbx.com/"

  matches [
    {
      :search => "body",
      :regexp => mikopbx_login,
      :name => "MikoPBX login landing",
    },
    {
      :search => "body",
      :version => mikopbx_login_version,
      :name => "MikoPBX login release",
    },
  ]
end
