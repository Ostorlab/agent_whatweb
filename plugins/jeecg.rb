##
# JeecgBoot fingerprint for the asset inventory and vulnerable-component matching.
#
# JeecgBoot (jeecgboot/JeecgBoot) serves its Vue 3 / Vben Admin single-page
# console from the site root. The shipped `index.html` carries the app root id
# `htmlRoot`, the `app-loading-title` loading shell and the default product
# title "JeecgBoot 企业级低代码平台" (the `VITE_GLOB_APP_TITLE` value). Those
# markers together identify the product; a generic Vben Admin console or a page
# that merely mentions JeecgBoot does not carry them.
#
# The landing does not name an application release. JeecgBoot's
# `/sys/version/app3version` document is the mobile-app update feed, not the
# server release, so the plugin does not extract a version; the companion CVE
# rules read the API behaviour themselves.
##
Plugin.define do
  name "JeecgBoot"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies jeecgboot/JeecgBoot, the Java low-code platform, from its shipped Vue 3 / Vben Admin console landing: the app root id, the app-loading shell and the default JeecgBoot product title. The landing carries no server release, so version extraction is a gap."
  website "https://github.com/jeecgboot/JeecgBoot"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<html[^>]*\bid=["']htmlRoot["'])(?=.*<title>[^<]*JeecgBoot[^<]*<\/title>)(?=.*\bclass=["'][^"']*app-loading-title[^"']*["'])/mi,
      :name => "JeecgBoot app shell and landing title",
    },
  ]
end
