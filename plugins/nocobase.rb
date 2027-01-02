##
# NocoBase fingerprint for the asset inventory and vulnerable-component matching.
#
# The shipped `@nocobase/app` client landing embeds the gateway-injected runtime
# configuration in the `<head>`:
#
#   window['__nocobase_public_path__'] = '/';
#   window['__nocobase_api_base_url__'] = '/api/';
#   window['__nocobase_api_client_storage_prefix__'] = 'NOCOBASE_';
#
# Requiring all three NocoBase-specific assignments identifies the product and
# rejects pages that only mention NocoBase or carry a title/asset hash. The
# landing exposes no release (the version is on an authenticated/runtime
# endpoint), so version extraction is a recorded gap; the companion
# CVE-2026-163906 check is behavioural and never version-gated.
##
nocobase_landing = /\A(?=.*window\['__nocobase_public_path__'\])(?=.*window\['__nocobase_api_base_url__'\])(?=.*window\['__nocobase_api_client_storage_prefix__'\])/mi

Plugin.define do
  name "NocoBase"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies NocoBase, the open-source no-code/low-code platform, from the runtime configuration assignments embedded in its shipped client landing. The landing exposes no release, so version extraction is a gap."
  website "https://github.com/nocobase/nocobase"

  matches [
    {
      :search => "body",
      :regexp => nocobase_landing,
      :name => "NocoBase runtime configuration landing",
    },
  ]
end
