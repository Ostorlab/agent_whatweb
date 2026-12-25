##
# HarnessRouter console fingerprint for the asset inventory and vulnerable
# component matching.
#
# The self-hosted and hosted consoles both serve an SSR login page whose exact
# title is `HarnessRouter: one API for every coding agent` and whose
# `application-name` meta value is `HarnessRouter`. The self-hosted page also
# advertises a self-hosted description, but the title and application name are
# enough to name the product without depending on an edition. A console bound
# to 0.0.0.0 answers `/` with a relative `/login` redirect, which WhatWeb
# follows; a direct `/login` scan matches the same page. The landing carries no
# release, so the plugin does not extract a version; the companion
# CVE-2026-159334 rule tests the default sign-in behaviour itself.
##
Plugin.define do
  name "HarnessRouter"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the HarnessRouter console from its exact landing title 'HarnessRouter: one API for every coding agent' and the application-name meta value 'HarnessRouter'. The landing carries no release, so version extraction is a gap."
  website "https://github.com/HarnessRouter/harnessrouter"

  matches [
    {
      :search => "body",
      :regexp => /<title[^>]*>\s*HarnessRouter:\s*one API for every coding agent\s*<\/title>/mi,
      :name => "HarnessRouter console title",
    },
    {
      :search => "body",
      :regexp => /<meta\b[^>]*(?:(?<=\s)name\s*=\s*["']application-name["'][^>]*(?<=\s)content\s*=\s*["']HarnessRouter["']|(?<=\s)content\s*=\s*["']HarnessRouter["'][^>]*(?<=\s)name\s*=\s*["']application-name["'])/mi,
      :name => "HarnessRouter application name",
    },
  ]
end
