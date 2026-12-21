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
gui_title_marker = /<title[^>]{0,64}>\s*Tools\s*[·]\s*GPT4Free\s*<\/title>/i
site_name_marker = /<meta\b(?=[^>]*\bproperty=(?:"og:site_name"|'og:site_name'))(?=[^>]*\bcontent=(?:"GPT4Free"|'GPT4Free'))[^>]*>/i
v1_title_marker = /<title[^>]{0,64}>\s*g4f\s*\/v1\s*API\s*<\/title>/i
gui_pair = /(?:#{gui_title_marker.source}[\s\S]*#{site_name_marker.source}|#{site_name_marker.source}[\s\S]*#{gui_title_marker.source})/i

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
      :regexp => gui_pair,
      :name => "GPT4Free GUI title and og:site_name marker",
    },
    {
      :search => "body",
      :regexp => v1_title_marker,
      :name => "g4f /v1 API landing title",
    },
  ]
end
