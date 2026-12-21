##
# GPT4Free fingerprint for the asset inventory and vulnerable-component matching.
#
# gpt4free serves either its GUI landing:
#
#   <title>Tools · GPT4Free</title>
#   <meta property="og:site_name" content="GPT4Free">
#
# or, with the GUI disabled, an API landing page:
#
#   <title>g4f /v1 API</title>
#
# The landings carry no release, so version extraction is not attempted; the
# Asteroid CVE-2026-156570 rule reads the anonymous /mcp handshake itself.
##
Plugin.define do
  name "GPT4Free"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies gpt4free from its GUI landing title and og:site_name, or from the GUI-less g4f /v1 API landing title. The landing carries no release, so version extraction is not attempted."
  website "https://github.com/xtekky/gpt4free"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]{0,64}>\s*Tools\s*[·]\s*GPT4Free\s*<\/title>)(?=.*og:site_name[^>]{0,256}content\s*=\s*["']GPT4Free["'])/mi,
      :name => "GPT4Free GUI title and og:site_name marker",
    },
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]{0,64}>\s*g4f\s*\/v1\s*API\s*<\/title>)/mi,
      :name => "g4f /v1 API landing title",
    },
  ]
end
