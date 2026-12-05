##
# AVideo fingerprint for the asset inventory and vulnerable-component matching.
#
# WWBN AVideo is the self-hosted video platform. Its public landing document
# (view/index.php, served as `/` by the shipped rewrite rules) loads the
# product's own `view/css/avideoDataTable.css`, the `plugin/Gallery/` assets
# and the `avideoLoader` element. Those three markers are shipped by the
# application and do not appear together on a generic dashboard.
#
# The landing footer names the template/schema version ("AVideo ® Platform
# v30.3"), not the application release, so the plugin does not extract a
# version; the companion CVE-2026-145040 rule reads the public video-list
# behaviour itself.
##
Plugin.define do
  name "AVideo"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies WWBN AVideo, the self-hosted video platform, from its landing document: the shipped avideoDataTable stylesheet, the plugin/Gallery/ assets and the avideoLoader element. The landing carries no application release, so version extraction is a gap."
  website "https://github.com/WWBN/AVideo"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*avideoDataTable\.css)(?=.*plugin\/Gallery\/)(?=.*avideoLoader)/mi,
      :name => "AVideo landing stylesheet, gallery assets and loader",
    },
  ]
end
