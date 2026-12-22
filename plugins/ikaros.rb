##
# Ikaros fingerprint for the asset inventory and vulnerable-component matching.
#
# Ikaros (ikaros-dev/ikaros) is a Java/Spring Boot media server. Its shipped
# default home page carries the exact title "Ikaros" and the heading "Ikaros
# default home page with theme <name>." on the same document. Requiring both
# markers within a small window keeps a page that merely mentions Ikaros, or a
# different product that reuses the word, from matching.
#
# The landing page carries no release. The release is exposed by the public
# /actuator/info document, which WhatWeb does not fetch at its default
# aggression, so version extraction is a recorded gap; the companion Asteroid
# CVE-2026-156925 rule reads that document itself.
##
Plugin.define do
  name "Ikaros"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Ikaros, the Spring Boot media server, from its default home page: the exact Ikaros title together with the Ikaros default home page heading. The landing carries no release, so version extraction is a gap."
  website "https://github.com/ikaros-dev/ikaros"

  matches [
    {
      :search => "body",
      # Both markers are emitted by the shipped default home template and sit
      # within a few hundred bytes of each other. The 2 KiB window keeps a page
      # that repeats one marker from walking the window for every occurrence.
      :regexp => /(?:<title[^>]*>\s*Ikaros\s*<\/title(?:(?!<title|>\s*Ikaros\s+default\s+home\s+page)[\s\S]){0,2048}?>\s*Ikaros\s+default\s+home\s+page|>\s*Ikaros\s+default\s+home\s+page(?:(?!<title|>\s*Ikaros\s+default\s+home\s+page)[\s\S]){0,2048}?<title[^>]*>\s*Ikaros\s*<\/title)/i,
      :name => "Ikaros title and default home page heading",
    },
  ]
end
