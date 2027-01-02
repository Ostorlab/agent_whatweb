##
# TrailSnap fingerprint for the asset inventory and vulnerable-component
# matching.
#
# TrailSnap (LC044/TrailSnap) serves its Vue single-page app landing from
# `package/website/index.html`. The template carries the Chinese display
# name `行影集` in the title and boot-splash block, plus the shipped
# `/manifest.webmanifest` link and `/logo.svg` boot logo:
#
#   <link rel="manifest" href="/manifest.webmanifest" />
#   <title>行影集 ✨</title>
#   <div class="boot-splash" role="status" aria-live="polite"
#        aria-label="行影集正在启动">
#     <img class="boot-splash__logo" src="/logo.svg" alt="行影集" />
#
# Requiring the title, the boot-splash aria label, the boot logo class and the
# manifest link together avoids matching a page that mentions 行影集 only in
# prose. The public `/.well-known/trailsnap` proxy and backend `/discovery`
# document carry the service name and release, but default-aggression WhatWeb
# only fetches `/`, so version extraction is a recorded gap; the companion
# CVE-2026-163961 Asteroid rule reads the discovery document itself.
##
Plugin.define do
  name "TrailSnap"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies TrailSnap, the self-hosted photo album server, from its shipped Vue boot-splash landing (the 行影集 title, boot-splash aria label, boot logo class and manifest link). The release is only served by /.well-known/trailsnap or /discovery, so version extraction is a gap."
  website "https://github.com/LC044/TrailSnap"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=[\s\S]*<title[^<>]*>\s*行影集\s*✨\s*<\/title>)(?=[\s\S]*<[a-z][^<>]*(?<=[\s"'])class=["'][^"']*(?<=[\s"'])boot-splash(?=[\s"'])[^"']*["'][^<>]*>)(?=[\s\S]*<[a-z][^<>]*(?<=[\s"'])aria-label=["']行影集正在启动["'][^<>]*>)(?=[\s\S]*<[a-z][^<>]*(?<=[\s"'])class=["'][^"']*(?<=[\s"'])boot-splash__logo(?=[\s"'])[^"']*["'][^<>]*>)(?=[\s\S]*<link[^<>]*(?<=[\s"'])href=["']\/manifest\.webmanifest["'][^<>]*>)/,
      :name => "TrailSnap boot-splash landing",
    },
  ]
end
