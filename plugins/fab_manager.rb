##
# Fab-manager fingerprint for the asset inventory and vulnerable-component
# matching.
#
# Fab-manager (sleede/fab-manager) serves its Angular SPA from the application
# root.  The rendered landing document bootstraps the `Fablab` global with
# module flags and carries the vendor footer link to `fab-manager.com`.  A
# customised fablab title does not remove either marker.  The landing does not
# carry an application release; the companion CVE-2026-146752 rule reads the
# products API behaviour itself.
##
Plugin.define do
  name "Fab-manager"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Sleede Fab-manager, the open-source FabLab management application, from its SPA bootstrap marker Fablab.machinesModule and the vendor footer link to fab-manager.com. The landing carries no application release, so version extraction is a gap."
  website "https://github.com/sleede/fab-manager"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*Fablab\.(?:machines|store|plans|spaces|trainings)Module)(?=.*Powered by\s*<a[^>]*href=["']https?:\/\/(?:www\.)?fab-manager\.com)/mi,
      :name => "Fab-manager SPA bootstrap and vendor link",
    },
  ]
end
