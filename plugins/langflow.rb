Plugin.define do
  name "Langflow"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the Langflow web application (Langflow OSS, the low-code builder for AI agents and flows) from the product title its single-page landing document carries. The landing exposes no release; the installed package version is served from /api/v1/version, which default WhatWeb aggression does not fetch, so version extraction is a gap recorded against the CVE rule."
  website "https://www.langflow.org"

  matches [
    {
      :search => "body",
      :regexp => /<title>\s*Langflow(?:\s*[-|·][^<]*)?\s*<\/title>/i,
      :name => "Langflow landing title",
    },
  ]
end
