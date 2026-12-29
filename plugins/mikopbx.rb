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
mikopbx_login = /<img[^>]*(?:src=["'][^"']*logo-mikopbx\.svg["'][^>]*id=["']login-logo["']|id=["']login-logo["'][^>]*src=["'][^"']*logo-mikopbx\.svg["'])/im
mikopbx_login_version = /globalPBXVersion\s*=\s*['"]([0-9]{4}\.[0-9A-Za-z._-]+)['"][\s\S]{0,65536}?<img[^>]*(?:src=["'][^"']*logo-mikopbx\.svg["'][^>]*id=["']login-logo["']|id=["']login-logo["'][^>]*src=["'][^"']*logo-mikopbx\.svg["'])/im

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
      :regexp => mikopbx_login_version,
      :version => mikopbx_login_version,
      :name => "MikoPBX login release",
    },
    {
      :search => "body",
      :regexp => mikopbx_login,
      :name => "MikoPBX login landing",
    },
  ]
end
