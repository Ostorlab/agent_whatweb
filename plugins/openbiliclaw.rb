##
# OpenBiliClaw fingerprint for the asset inventory and vulnerable-component
# matching.
#
# OpenBiliClaw (whiteguo233/OpenBiliClaw) serves a desktop SPA, a first-run
# setup wizard and a mobile PWA from the same backend. Every landing carries
# the product title plus one product-specific marker:
#
#   <title>OpenBiliClaw 推荐首页</title> ... class="brand-title">OpenBiliClaw
#   <title>OpenBiliClaw · 首次设置</title> ... OpenBiliClawSourceStatus
#   <title>OpenBiliClaw</title> ... href="manifest.json"
#
# The root redirects to /web or /setup/; WhatWeb follows redirects at the
# agent's default aggression and then matches the landing. Requiring the title
# and one of the three markers avoids matching a page that merely mentions the
# product. The landings carry no release, so version extraction is a recorded
# gap; the companion CVE-2026-150771 rule is behavioural and does not need it.
##
Plugin.define do
  name "OpenBiliClaw"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the OpenBiliClaw desktop, setup or mobile landing from its exact product title plus a product-specific page marker. The landings carry no release, so version extraction is a gap."
  website "https://github.com/whiteguo233/OpenBiliClaw"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*OpenBiliClaw(?:\s*·\s*首次设置|\s*推荐首页)?\s*<\/title>)(?=.*(?:class="brand-title">OpenBiliClaw|OpenBiliClawSourceStatus|href="manifest\.json"))/mi,
      :name => "OpenBiliClaw landing title and product marker",
    },
  ]
end
