##
# Alerta fingerprint for the asset inventory and vulnerable-component matching.
#
# Alerta (alerta/alerta) is served either as its API at the mount root, whose
# landing document is the JSON index
#
#   {"status":"ok","uri":"...","data":{"description":"Alerta API"},"links":[...]}
#
# or as the alerta-webui console, whose shipped public/index.html carries
#
#   <title>Alerta</title>
#   <meta name="application-name" content="Alerta"/>
#
# Requiring the exact "Alerta API" description together with the links array
# avoids matching a page that only mentions Alerta, and requiring both the
# title and the application-name metadata avoids a page whose title is the
# generic word. The landing and the console asset carry no release, so the
# plugin extracts no version; the companion CVE rule reads the public /config
# document, whose default alarm model is named "Alerta <version>".
##
api_description_marker = /"description"\s*:\s*"Alerta API"/
api_links_marker = /"links"\s*:/
title_marker = /<title[^>]*>\s*Alerta\s*<\/title>/
application_name_marker = /<meta\b(?=[^>]*\bname=(?:"application-name"|'application-name'))(?=[^>]*\bcontent=(?:"Alerta"|'Alerta'))[^>]*>/i

api_index = /(?:#{api_description_marker.source}[\s\S]*#{api_links_marker.source}|#{api_links_marker.source}[\s\S]*#{api_description_marker.source})/
console_pair = /(?:#{title_marker.source}[\s\S]*#{application_name_marker.source}|#{application_name_marker.source}[\s\S]*#{title_marker.source})/i

Plugin.define do
  name "Alerta"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the Alerta monitoring and alerting server from its API index document or the alerta-webui console metadata. The landing carries no release, so version extraction is a gap and the companion CVE rule reads the public /config document itself."
  website "https://alerta.io/"

  matches [
    {
      :search => "body",
      :regexp => api_index,
      :name => "Alerta API index description and links",
    },
    {
      :search => "body",
      :regexp => console_pair,
      :name => "Alerta console title and application-name",
    },
  ]
end
