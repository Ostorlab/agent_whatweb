##
# Pika fingerprint for the asset inventory and vulnerable-component matching.
#
# Pika is a self-hosted probe monitoring server. Its public landing is rendered
# from the shipped theme and always carries the runtime configuration script
# that bootstraps the SPA:
#
#   <title>皮卡监控 | Pika Monitor</title>
#   <script id="pika-runtime-config">window.PikaRuntime={"apiVersion":"v1",
#     ... "system":{"...","version":"0.3.0"} ...};</script>
#
# The runtime script id and the `window.PikaRuntime` global are product
# specific; the title is operator-configurable and is not required. The
# release is read from the `system.version` value in the same document; a dev
# build or an older page without the version is still identified without a
# version.
##
pika_runtime = /<script\b[^>]*\bid\s*=\s*["']pika-runtime-config["'][^>]*>\s*window\.PikaRuntime\s*=/mi
pika_version = /<script\b[^>]*\bid\s*=\s*["']pika-runtime-config["'][^>]*>\s*window\.PikaRuntime\s*=.*?"system"\s*:\s*\{[^}]*"version"\s*:\s*"([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})"/m

Plugin.define do
  name "Pika"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Pika, the self-hosted probe monitoring server, from the shipped pika-runtime-config bootstrap script and reads the release from its system.version field."
  website "https://github.com/pika-monitor/pika"

  matches [
    {
      :search => "body",
      :regexp => pika_runtime,
      :name => "Pika runtime bootstrap",
    },
    {
      :search => "body",
      :version => pika_version,
      :name => "Pika release (system.version)",
    },
  ]
end
