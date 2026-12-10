##
# Microsoft SharePoint Server fingerprint for the asset inventory and
# vulnerable-component matching.
#
# SharePoint adds its build to the `MicrosoftSharePointTeamServices` response
# header, for example:
#
#   MicrosoftSharePointTeamServices: 16.0.20326.20440
#
# The header is documented in the Microsoft Open Specifications ([MS-WEBDAVE]
# shows `MicrosoftSharePointTeamServices: 12.0.0.4518`) and has carried the
# product build since SharePoint 2007. The Companion Asteroid checks read the
# same build for the SharePoint Server Subscription Edition advisories. The
# header names SharePoint and the release, so the component can be matched to
# those advisories.
#
# The plugin uses WhatWeb's landing response (plus redirects at the default
# aggression) and makes no extra request. SharePoint 2016, 2019 and Subscription
# Edition share the 16.0 branch, so the version is reported as observed rather
# than interpreted.
##
Plugin.define do
  name "Microsoft SharePoint Server"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Microsoft SharePoint Server. The MicrosoftSharePointTeamServices response header publishes the server build, which identifies the product and the observed release for the asset inventory and vulnerable-component matching."
  website "https://learn.microsoft.com/sharepoint/"

  matches [
    {
      :search => "headers[microsoftsharepointteamservices]",
      :regexp => /\A\s*(?:12|14|15|16)\.0\.(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})\s*\z/,
      :name => "MicrosoftSharePointTeamServices SharePoint build header",
    },
    {
      :search => "headers[microsoftsharepointteamservices]",
      :version => /\A\s*((?:12|14|15|16)\.0\.(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4}))\s*\z/,
    },
  ]
end
