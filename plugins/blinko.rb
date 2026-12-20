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
# Requiring the exact title together with the application-name meta (or the
# self-hosted description) avoids matching a page that only mentions Blinko in
# prose. A deployment that rebranded the shipped <title> while keeping both
# product metadata markers is identified by the third match. The landing
# carries no release, so the plugin extracts no version.
##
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
      :regexp => /(?:<title[^>]*>\s*Blinko\s*<\/title>[\s\S]*<meta\s+name=(?:"application-name"|'application-name')\s+content=(?:"Blinko"|'Blinko')|<meta\s+name=(?:"application-name"|'application-name')\s+content=(?:"Blinko"|'Blinko')[\s\S]*<title[^>]*>\s*Blinko\s*<\/title>)/i,
      :name => "Blinko title and application-name",
    },
    {
      :search => "body",
      :regexp => /(?:<title[^>]*>\s*Blinko\s*<\/title>[\s\S]*<meta\s+name=(?:"description"|'description')\s+content=(?:"Blinko self-hosted personal note"|'Blinko self-hosted personal note')|<meta\s+name=(?:"description"|'description')\s+content=(?:"Blinko self-hosted personal note"|'Blinko self-hosted personal note')[\s\S]*<title[^>]*>\s*Blinko\s*<\/title>)/i,
      :name => "Blinko title and self-hosted description",
    },
    {
      :search => "body",
      :regexp => /(?:<meta\s+name=(?:"application-name"|'application-name')\s+content=(?:"Blinko"|'Blinko')[\s\S]*<meta\s+name=(?:"description"|'description')\s+content=(?:"Blinko self-hosted personal note"|'Blinko self-hosted personal note')|<meta\s+name=(?:"description"|'description')\s+content=(?:"Blinko self-hosted personal note"|'Blinko self-hosted personal note')[\s\S]*<meta\s+name=(?:"application-name"|'application-name')\s+content=(?:"Blinko"|'Blinko'))/i,
      :name => "Blinko application-name and self-hosted description",
    },
  ]
end
