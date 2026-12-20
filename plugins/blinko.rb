##
# Blinko fingerprint for the asset inventory and vulnerable-component matching.
#
# Blinko (blinkospace/blinko) serves a Vite/React shell whose shipped
# app/index.html carries:
#
#   <title>Blinko</title>
#   <meta name="application-name" content="Blinko" />
#   <meta name="description" content="Blinko self-hosted personal note" />
#
# Requiring the title together with one metadata marker avoids matching a page
# that only mentions Blinko in prose. A deployment that rebranded the shipped
# <title> while keeping both product metadata markers is identified by the
# metadata pair. The landing carries no release, so the plugin extracts no
# version.
#
# The three pair patterns are composed from the shared marker regexes below so
# the title-based and metadata-based matches cannot drift apart.
##
title_marker = /<title[^>]*>\s*Blinko\s*<\/title>/
application_name_marker = /<meta\s+name=(?:"application-name"|'application-name')\s+content=(?:"Blinko"|'Blinko')/
description_marker = /<meta\s+name=(?:"description"|'description')\s+content=(?:"Blinko self-hosted personal note"|'Blinko self-hosted personal note')/

marker_pair = lambda do |first, second|
  /(?:#{first.source}[\s\S]*#{second.source}|#{second.source}[\s\S]*#{first.source})/i
end
title_and_application_name = marker_pair.call(title_marker, application_name_marker)
title_and_description = marker_pair.call(title_marker, description_marker)
application_name_and_description = marker_pair.call(application_name_marker, description_marker)

Plugin.define do
  name "Blinko"
  authors [
    "Ostorlab",
  ]
  version "0.2"
  description "Identifies the Blinko self-hosted note landing from its exact title/application-name/description metadata, including a rebranded title."
  website "https://github.com/blinkospace/blinko"

  matches [
    {
      :search => "body",
      :regexp => title_and_application_name,
      :name => "Blinko title and application-name",
    },
    {
      :search => "body",
      :regexp => title_and_description,
      :name => "Blinko title and self-hosted description",
    },
    {
      :search => "body",
      :regexp => application_name_and_description,
      :name => "Blinko application-name and self-hosted description",
    },
  ]
end
