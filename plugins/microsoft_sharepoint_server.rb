##
# Microsoft SharePoint Server fingerprint for the asset inventory and
# vulnerable-component matching.
#
# SharePoint adds the MicrosoftSharePointTeamServices response header to its
# pages. The value carries the installed build, commonly as
# ``16.0.0.<build>`` (for example 16.0.0.19725) and sometimes as a full
# ``16.0.<build>.<revision>``. Upstream WhatWeb already has a
# Microsoft-Sharepoint plugin that matches the same header and body markers,
# but it emits the non-canonical name ``Microsoft-Sharepoint``. This plugin
# emits the vendor/advisory name used by the inventory and Threat Center so
# the same build can be matched, and extracts the version from the header.
# It uses only the landing response that WhatWeb already requests at its
# default aggression.
##
Plugin.define do
  name "Microsoft SharePoint Server"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Microsoft SharePoint Server from the MicrosoftSharePointTeamServices response header and extracts the installed build. The header may omit the patch revision; a version observation is not proof of a patch level."
  website "https://learn.microsoft.com/en-us/sharepoint/"

  matches [
    {
      :name => "MicrosoftSharePointTeamServices HTTP header",
      :search => "headers[microsoftsharepointteamservices]",
      :version => /^\s*(\d{1,3}\.\d{1,3}\.\d{1,5}\.\d{1,5})\s*$/,
    },
  ]
end
