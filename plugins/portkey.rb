##
# Portkey AI Gateway fingerprint for the asset inventory and vulnerable
# component matching.
#
# Portkey AI Gateway serves the constant text `AI Gateway says hey!` from its
# root route in every release and every deployment mode. The local UI at
# /public/ carries the exact title `Portkey AI Gateway`; that page is only
# registered in the default local mode, so the title is a secondary marker for
# scans that target it directly. Neither response carries the application
# release, so the plugin does not extract a version; the companion
# CVE-2026-156320 rule reads the log-stream behaviour itself.
##
Plugin.define do
  name "Portkey AI Gateway"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  # The root body is the primary marker; the UI title is only served on the
  # local-mode page that a direct scan of /public/ can reach.
  description "Identifies Portkey AI Gateway from its constant root response 'AI Gateway says hey!' or the local UI title 'Portkey AI Gateway'. The landing carries no application release, so version extraction is a gap."
  website "https://github.com/Portkey-AI/gateway"

  matches [
    {
      :search => "body",
      :regexp => /\A\s*AI Gateway says hey!\s*\z/,
      :name => "Portkey AI Gateway root response",
    },
    {
      :search => "body",
      :regexp => /<title[^>]*>\s*Portkey AI Gateway\s*<\/title>/mi,
      :name => "Portkey AI Gateway local UI title",
    },
  ]
end
