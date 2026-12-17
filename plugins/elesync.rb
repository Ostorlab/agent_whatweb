##
# EleSync fingerprint for the asset inventory and vulnerable-component
# matching.
#
# EleSync is a local-first AI workspace whose Python dashboard serves a
# product-specific landing. The dashboard document carries the exact
# `<title>EleSync</title>`, an `apple-mobile-web-app-title` of `EleSync` and the
# shipped `/static/dashboard-command-center.css`; a deployment with the optional
# login enabled redirects `/` to `/login`, whose document carries
# `<title>Sign in to EleSync</title>` and `/static/login.js`.
#
# Neither document carries the application release, so version extraction is a
# gap; the CVE-2026-86001 rule reads the `/assets/` behaviour itself.
##
Plugin.define do
  name "EleSync"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the EleSync dashboard or login document from its exact product title and shipped dashboard or login asset. The documents carry no release, so version extraction is a gap."
  website "https://github.com/darknodebros/elesync"

  matches [
    {
      :search => "body",
      :regexp => /<title>EleSync<\/title>[\s\S]{0,2000}\/static\/dashboard-command-center\.css/,
      :name => "EleSync dashboard title and dashboard asset",
    },
    {
      :search => "body",
      :regexp => /<title>Sign in to EleSync<\/title>[\s\S]{0,1000}\/static\/login\.js/,
      :name => "EleSync login title and login asset",
    },
  ]
end
