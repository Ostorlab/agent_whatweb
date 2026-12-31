##
# SGLang fingerprint for the asset inventory and vulnerable-component matching.
#
# SGLang is the self-hosted LLM serving framework. Its default root route
# returns the banner "SGLang is running"; FastAPI serves a plain string as a
# JSON-encoded body (with the surrounding double quotes), while a plain-text
# proxy may strip the JSON encoding:
#
#   "SGLang is running"
#
# The body is the whole response, not a title or a prose mention, so a page
# that merely talks about SGLang does not match. A deployment that moves the
# Ollama-compatible root with SGLANG_OLLAMA_ROOT_ROUTE returns
# "Ollama is running" there and a 404 at "/", so that configuration is not
# identified by this landing check. The root exposes no release, so version
# extraction is a recorded gap; the Asteroid CVE-2026-15977/15978 check is
# behavioural and does not depend on it.
##
sglang_root = /\A\s*"?\s*SGLang is running\s*"?\s*\z/mi

Plugin.define do
  name "SGLang"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies SGLang, the LLM serving framework, from its default root banner 'SGLang is running' (JSON-quoted or plain text). The root exposes no release, so version extraction is a gap."
  website "https://github.com/sgl-project/sglang"

  matches [
    {
      :search => "body",
      :regexp => sglang_root,
      :name => "SGLang root banner",
    },
  ]
end
